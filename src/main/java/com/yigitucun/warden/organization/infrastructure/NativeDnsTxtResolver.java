package com.yigitucun.warden.organization.infrastructure;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

import com.yigitucun.warden.organization.application.DnsTxtResolver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Pure-Java RFC 1035 DNS TXT wire-protocol client (UDP with TCP fallback on TC truncation).
 *
 * <p>Avoids {@code javax.naming} / JNDI completely so GraalVM Native Image builds cleanly with
 * zero reflection hints.
 */
@Component
public class NativeDnsTxtResolver implements DnsTxtResolver {

	private static final Logger log = LoggerFactory.getLogger(NativeDnsTxtResolver.class);

	public static final int DNS_PORT = 53;
	public static final int TYPE_TXT = 16;
	public static final int CLASS_IN = 1;
	public static final int RCODE_NOERROR = 0;
	public static final int RCODE_NXDOMAIN = 3;

	static final int HEADER_LENGTH = 12;
	static final int FLAG_QR = 0x8000;
	static final int FLAG_TC = 0x0200;
	static final int FLAG_RD = 0x0100;
	static final int RCODE_MASK = 0x000F;
	static final int MAX_UDP_RESPONSE_BYTES = 4_096;
	static final int MAX_TCP_RESPONSE_BYTES = 65_535;
	static final int MAX_COMPRESSION_HOPS = 64;
	static final int MAX_WIRE_NAME_LENGTH = 255;
	static final int MAX_LABEL_LENGTH = 63;

	private static final Path RESOLV_CONF_PATH = Path.of("/etc/resolv.conf");
	private static final List<String> FALLBACK_NAMESERVERS = List.of("1.1.1.1", "8.8.8.8");
	private static final Pattern IPV4_LITERAL = Pattern.compile(
			"^(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
	private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9a-fA-F:]+$");

	private final WardenDnsProperties properties;
	private final List<InetSocketAddress> fixedNameservers;
	private final int timeoutMs;
	private final SecureRandom secureRandom = new SecureRandom();

	@Autowired
	public NativeDnsTxtResolver(WardenDnsProperties properties) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.fixedNameservers = null;
		this.timeoutMs = Math.clamp(properties.getTimeoutMs(), 100, WardenDnsProperties.MAX_TIMEOUT_MS);
	}

	public NativeDnsTxtResolver(List<InetSocketAddress> nameservers, int timeoutMs) {
		this.properties = null;
		this.fixedNameservers = List.copyOf(Objects.requireNonNull(nameservers, "nameservers must not be null"));
		this.timeoutMs = Math.clamp(timeoutMs, 100, WardenDnsProperties.MAX_TIMEOUT_MS);
	}

	@Override
	public List<String> resolveTxtRecords(String hostname) {
		if (hostname == null || hostname.isBlank()) {
			throw new IllegalArgumentException("DNS hostname must not be blank");
		}
		List<InetSocketAddress> nameservers = resolveNameservers();
		if (nameservers.isEmpty()) {
			throw new DnsResolutionException("No DNS nameservers available");
		}

		IOException lastError = null;
		int lastServerErrorRcode = -1;
		for (InetSocketAddress server : nameservers) {
			int txId = this.secureRandom.nextInt(0x10000);
			byte[] query = encodeTxtQuery(txId, hostname);
			try {
				DnsResponse response = queryUdp(server, query, txId);
				if (response.truncated()) {
					response = queryTcp(server, query, txId);
				}
				if (response.rcode() == RCODE_NOERROR) {
					return response.txtRecords();
				}
				if (response.rcode() == RCODE_NXDOMAIN) {
					return List.of();
				}
				lastServerErrorRcode = response.rcode();
				log.debug("DNS TXT query returned RCODE {} from {}", response.rcode(), server.getAddress().getHostAddress());
			}
			catch (IOException | IllegalArgumentException ex) {
				lastError = ex instanceof IOException ioEx ? ioEx : new IOException("Malformed DNS response", ex);
				log.debug("DNS TXT query failed against {}: {}", server.getAddress().getHostAddress(), ex.getMessage());
			}
		}

		if (lastServerErrorRcode >= 0) {
			throw new DnsResolutionException("DNS TXT resolution failed with server error RCODE " + lastServerErrorRcode);
		}
		throw new DnsResolutionException("DNS TXT resolution failed", lastError);
	}

	private DnsResponse queryUdp(InetSocketAddress server, byte[] query, int txId) throws IOException {
		long deadlineNanos = System.nanoTime() + (this.timeoutMs * 1_000_000L);
		try (DatagramSocket socket = new DatagramSocket()) {
			DatagramPacket requestPacket = new DatagramPacket(query, query.length, server);
			socket.send(requestPacket);

			byte[] buffer = new byte[MAX_UDP_RESPONSE_BYTES];
			while (true) {
				long remainingMs = (deadlineNanos - System.nanoTime()) / 1_000_000L;
				if (remainingMs <= 0) {
					throw new SocketTimeoutException("DNS UDP query timed out");
				}
				socket.setSoTimeout((int) Math.max(1L, Math.min(remainingMs, this.timeoutMs)));
				DatagramPacket responsePacket = new DatagramPacket(buffer, buffer.length);
				socket.receive(responsePacket);

				// Ignore stray packets from unexpected source address/port.
				if (responsePacket.getPort() != server.getPort()
						|| !Objects.equals(responsePacket.getAddress(), server.getAddress())) {
					continue;
				}
				int len = responsePacket.getLength();
				if (len < HEADER_LENGTH) {
					continue;
				}
				int responseId = readUnsignedShort(buffer, 0);
				if (responseId != txId) {
					continue;
				}
				return decodeTxtResponse(buffer, len, txId);
			}
		}
	}

	private DnsResponse queryTcp(InetSocketAddress server, byte[] query, int txId) throws IOException {
		try (Socket socket = new Socket()) {
			socket.connect(server, this.timeoutMs);
			socket.setSoTimeout(this.timeoutMs);

			DataOutputStream out = new DataOutputStream(socket.getOutputStream());
			out.writeShort(query.length);
			out.write(query);
			out.flush();

			DataInputStream in = new DataInputStream(socket.getInputStream());
			int responseLength = in.readUnsignedShort();
			if (responseLength < HEADER_LENGTH || responseLength > MAX_TCP_RESPONSE_BYTES) {
				throw new IOException("Invalid DNS TCP response length: " + responseLength);
			}
			byte[] payload = in.readNBytes(responseLength);
			if (payload.length != responseLength) {
				throw new IOException("Truncated DNS TCP response payload");
			}
			return decodeTxtResponse(payload, payload.length, txId);
		}
	}

	private List<InetSocketAddress> resolveNameservers() {
		if (this.fixedNameservers != null) {
			return this.fixedNameservers;
		}
		List<String> configured = this.properties.getNameservers();
		if (configured != null && !configured.isEmpty()) {
			List<InetSocketAddress> parsed = parseConfiguredNameservers(configured);
			if (!parsed.isEmpty()) {
				return parsed;
			}
		}
		if (Files.isReadable(RESOLV_CONF_PATH)) {
			try {
				String content = Files.readString(RESOLV_CONF_PATH, StandardCharsets.UTF_8);
				List<InetSocketAddress> parsed = parseResolvConf(content);
				if (!parsed.isEmpty()) {
					return parsed;
				}
			}
			catch (IOException ex) {
				log.debug("Could not read /etc/resolv.conf: {}", ex.getMessage());
			}
		}
		return parseConfiguredNameservers(FALLBACK_NAMESERVERS);
	}

	public static byte[] encodeTxtQuery(int transactionId, String hostname) {
		if (hostname == null || hostname.isBlank()) {
			throw new IllegalArgumentException("Hostname must not be blank");
		}
		String stripped = hostname.trim().toLowerCase(Locale.ROOT);
		if (stripped.endsWith(".")) {
			stripped = stripped.substring(0, stripped.length() - 1);
		}
		if (stripped.isEmpty()) {
			throw new IllegalArgumentException("Hostname must not be empty");
		}

		ByteArrayOutputStream out = new ByteArrayOutputStream(HEADER_LENGTH + stripped.length() + 6);
		// Header: ID, Flags (RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
		writeShort(out, transactionId & 0xFFFF);
		writeShort(out, FLAG_RD);
		writeShort(out, 1);
		writeShort(out, 0);
		writeShort(out, 0);
		writeShort(out, 0);

		String[] labels = stripped.split("\\.", -1);
		int wireNameLength = 1; // trailing zero byte
		for (String label : labels) {
			byte[] labelBytes = label.getBytes(StandardCharsets.US_ASCII);
			if (labelBytes.length == 0 || labelBytes.length > MAX_LABEL_LENGTH) {
				throw new IllegalArgumentException("Invalid DNS label length: " + labelBytes.length);
			}
			wireNameLength += 1 + labelBytes.length;
			if (wireNameLength > MAX_WIRE_NAME_LENGTH) {
				throw new IllegalArgumentException("DNS hostname exceeds wire length limit");
			}
			out.write(labelBytes.length);
			out.write(labelBytes, 0, labelBytes.length);
		}
		out.write(0);

		writeShort(out, TYPE_TXT);
		writeShort(out, CLASS_IN);
		return out.toByteArray();
	}

	public static DnsResponse decodeTxtResponse(byte[] packet, int length, int expectedTransactionId) {
		if (packet == null || length < HEADER_LENGTH || length > packet.length) {
			throw new IllegalArgumentException("Invalid DNS response length");
		}
		int txId = readUnsignedShort(packet, 0);
		int expectedId = expectedTransactionId & 0xFFFF;
		if (txId != expectedId) {
			throw new IllegalArgumentException("DNS transaction ID mismatch");
		}
		int flags = readUnsignedShort(packet, 2);
		if ((flags & FLAG_QR) == 0) {
			throw new IllegalArgumentException("DNS packet is not a response");
		}
		boolean truncated = (flags & FLAG_TC) != 0;
		int rcode = flags & RCODE_MASK;
		if (truncated) {
			return new DnsResponse(txId, rcode, true, List.of());
		}
		if (rcode != RCODE_NOERROR) {
			return new DnsResponse(txId, rcode, false, List.of());
		}

		int qdCount = readUnsignedShort(packet, 4);
		int anCount = readUnsignedShort(packet, 6);
		int offset = HEADER_LENGTH;

		for (int i = 0; i < qdCount; i++) {
			offset = skipName(packet, length, offset);
			if (offset + 4 > length) {
				throw new IllegalArgumentException("Truncated DNS question section");
			}
			offset += 4; // QTYPE (2) + QCLASS (2)
		}

		List<String> txtRecords = new ArrayList<>();
		for (int i = 0; i < anCount; i++) {
			offset = skipName(packet, length, offset);
			if (offset + 10 > length) {
				throw new IllegalArgumentException("Truncated DNS answer header");
			}
			int rrType = readUnsignedShort(packet, offset);
			int rrClass = readUnsignedShort(packet, offset + 2);
			// TTL occupies bytes [offset + 4, offset + 8)
			int rdLength = readUnsignedShort(packet, offset + 8);
			offset += 10;

			int rdataEnd = offset + rdLength;
			if (rdataEnd > length) {
				throw new IllegalArgumentException("Truncated DNS RDATA");
			}

			if (rrType == TYPE_TXT && rrClass == CLASS_IN) {
				StringBuilder combined = new StringBuilder();
				int pos = offset;
				while (pos < rdataEnd) {
					int chunkLen = packet[pos] & 0xFF;
					pos++;
					if (pos + chunkLen > rdataEnd) {
						throw new IllegalArgumentException("Malformed DNS TXT character-string");
					}
					combined.append(new String(packet, pos, chunkLen, StandardCharsets.UTF_8));
					pos += chunkLen;
				}
				txtRecords.add(combined.toString());
			}
			offset = rdataEnd;
		}

		return new DnsResponse(txId, rcode, false, List.copyOf(txtRecords));
	}

	static int skipName(byte[] packet, int length, int startOffset) {
		int pos = startOffset;
		int hops = 0;
		boolean jumped = false;
		int returnOffset = -1;

		while (true) {
			if (pos >= length) {
				throw new IllegalArgumentException("Truncated DNS name");
			}
			int len = packet[pos] & 0xFF;
			int typeBits = len & 0xC0;
			if (typeBits == 0xC0) {
				if (pos + 1 >= length) {
					throw new IllegalArgumentException("Truncated DNS compression pointer");
				}
				int target = ((len & 0x3F) << 8) | (packet[pos + 1] & 0xFF);
				if (target >= length) {
					throw new IllegalArgumentException("DNS compression pointer out of bounds");
				}
				hops++;
				if (hops > MAX_COMPRESSION_HOPS) {
					throw new IllegalArgumentException("DNS compression pointer hop limit exceeded");
				}
				if (!jumped) {
					returnOffset = pos + 2;
					jumped = true;
				}
				pos = target;
			}
			else if (typeBits == 0x00) {
				if (len == 0) {
					return jumped ? returnOffset : pos + 1;
				}
				pos += 1 + len;
				if (pos > length) {
					throw new IllegalArgumentException("Truncated DNS label");
				}
			}
			else {
				throw new IllegalArgumentException("Unsupported DNS label type");
			}
		}
	}

	public static List<InetSocketAddress> parseResolvConf(String content) {
		if (content == null || content.isBlank()) {
			return List.of();
		}
		List<InetSocketAddress> servers = new ArrayList<>();
		String[] lines = content.split("\\R");
		for (String rawLine : lines) {
			String line = stripComment(rawLine).trim();
			if (line.isEmpty()) {
				continue;
			}
			String[] parts = line.split("\\s+");
			if (parts.length >= 2 && "nameserver".equalsIgnoreCase(parts[0])) {
				InetSocketAddress addr = parseNameserver(parts[1]);
				if (addr != null) {
					servers.add(addr);
				}
			}
		}
		return List.copyOf(servers);
	}

	private static List<InetSocketAddress> parseConfiguredNameservers(List<String> entries) {
		List<InetSocketAddress> servers = new ArrayList<>();
		for (String entry : entries) {
			InetSocketAddress addr = parseNameserver(entry);
			if (addr != null) {
				servers.add(addr);
			}
		}
		return List.copyOf(servers);
	}

	static InetSocketAddress parseNameserver(String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		String trimmed = raw.trim();
		String host = trimmed;
		int port = DNS_PORT;

		if (trimmed.startsWith("[")) {
			int closeBracket = trimmed.indexOf(']');
			if (closeBracket <= 1) {
				return null;
			}
			host = trimmed.substring(1, closeBracket);
			if (closeBracket + 1 < trimmed.length()) {
				if (trimmed.charAt(closeBracket + 1) != ':') {
					return null;
				}
				port = parsePort(trimmed.substring(closeBracket + 2));
				if (port <= 0) {
					return null;
				}
			}
		}
		else {
			int firstColon = trimmed.indexOf(':');
			int lastColon = trimmed.lastIndexOf(':');
			if (firstColon > 0 && firstColon == lastColon) {
				host = trimmed.substring(0, firstColon);
				port = parsePort(trimmed.substring(firstColon + 1));
				if (port <= 0) {
					return null;
				}
			}
		}

		// Strip IPv6 zone ID (e.g. fe80::1%eth0) check only numeric literal to avoid triggering DNS lookup.
		String zoneStripped = host;
		int percent = host.indexOf('%');
		if (percent > 0) {
			zoneStripped = host.substring(0, percent);
		}
		boolean looksNumeric = IPV4_LITERAL.matcher(zoneStripped).matches()
				|| (zoneStripped.contains(":") && IPV6_CHARS.matcher(zoneStripped).matches());
		if (!looksNumeric) {
			return null;
		}
		try {
			return new InetSocketAddress(InetAddress.getByName(host), port);
		}
		catch (UnknownHostException ex) {
			return null;
		}
	}

	private static int parsePort(String rawPort) {
		try {
			int port = Integer.parseInt(rawPort);
			return (port >= 1 && port <= 65535) ? port : -1;
		}
		catch (NumberFormatException ex) {
			return -1;
		}
	}

	private static String stripComment(String line) {
		int hash = line.indexOf('#');
		int semi = line.indexOf(';');
		int cut = -1;
		if (hash >= 0 && semi >= 0) {
			cut = Math.min(hash, semi);
		}
		else if (hash >= 0) {
			cut = hash;
		}
		else if (semi >= 0) {
			cut = semi;
		}
		return cut >= 0 ? line.substring(0, cut) : line;
	}

	private static void writeShort(ByteArrayOutputStream out, int value) {
		out.write((value >>> 8) & 0xFF);
		out.write(value & 0xFF);
	}

	private static int readUnsignedShort(byte[] data, int offset) {
		return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
	}

	public record DnsResponse(int transactionId, int rcode, boolean truncated, List<String> txtRecords) {

		public DnsResponse {
			txtRecords = txtRecords == null ? List.of() : List.copyOf(txtRecords);
		}

	}

	public static final class DnsResolutionException extends RuntimeException {

		public DnsResolutionException(String message) {
			super(message);
		}

		public DnsResolutionException(String message, Throwable cause) {
			super(message, cause);
		}

	}

}
