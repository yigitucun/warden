package com.yigitucun.warden.attackprotection.domain;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * Pure-JDK, immutable, thread-safe IPv4/IPv6 and CIDR allowlist matcher.
 *
 * <p>Strictly parses numeric IP literals without ever performing DNS lookups.
 */
public final class IpAllowListMatcher {

	public static final int MAX_ALLOWLIST_LENGTH = 8_192;
	public static final IpAllowListMatcher EMPTY = new IpAllowListMatcher(List.of());

	private final List<CidrEntry> entries;

	private IpAllowListMatcher(List<CidrEntry> entries) {
		this.entries = entries;
	}

	public boolean isEmpty() {
		return this.entries.isEmpty();
	}

	public int size() {
		return this.entries.size();
	}

	public boolean matches(String clientIp) {
		if (this.entries.isEmpty() || clientIp == null || clientIp.isBlank()) {
			return false;
		}
		byte[] addressBytes = parseClientAddressBytes(clientIp);
		if (addressBytes == null) {
			return false;
		}
		for (CidrEntry entry : this.entries) {
			if (entry.matches(addressBytes)) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Strictly parses a single numeric IPv4 or IPv6 literal without DNS lookups.
	 * Rejects CIDR ranges, brackets, zone IDs, whitespace, leading zeros in IPv4 octets,
	 * and hostnames. Returns canonical IPv4 dotted-quad or RFC 5952 compressed lowercase IPv6,
	 * or {@code null} if invalid.
	 */
	public static String parseSingleIpLiteral(String raw) {
		if (raw == null) {
			return null;
		}
		String trimmed = raw.trim();
		if (trimmed.isEmpty() || trimmed.length() > 64) {
			return null;
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (c == '/' || c == '[' || c == ']' || c == '%' || Character.isWhitespace(c)) {
				return null;
			}
		}
		if (trimmed.indexOf(':') < 0) {
			byte[] ipv4 = parseStrictIpv4BytesNoLeadingZeros(trimmed);
			if (ipv4 == null) {
				return null;
			}
			return (ipv4[0] & 0xFF) + "." + (ipv4[1] & 0xFF) + "." + (ipv4[2] & 0xFF) + "." + (ipv4[3] & 0xFF);
		}
		InetAddress addr;
		try {
			addr = InetAddress.ofLiteral(trimmed);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
		if (addr instanceof Inet4Address ipv4Addr) {
			return ipv4Addr.getHostAddress();
		}
		if (addr instanceof Inet6Address ipv6Addr) {
			return formatRfc5952Ipv6(ipv6Addr.getAddress());
		}
		return null;
	}

	private static byte[] parseStrictIpv4BytesNoLeadingZeros(String ipPart) {
		if (ipPart.isEmpty()) {
			return null;
		}
		byte[] bytes = new byte[4];
		int octetIndex = 0;
		int value = 0;
		int digits = 0;
		boolean startsWithZero = false;
		for (int i = 0; i < ipPart.length(); i++) {
			char c = ipPart.charAt(i);
			if (c == '.') {
				if (digits == 0 || octetIndex >= 3) {
					return null;
				}
				bytes[octetIndex++] = (byte) value;
				value = 0;
				digits = 0;
				startsWithZero = false;
			}
			else if (c >= '0' && c <= '9') {
				if (digits == 0 && c == '0') {
					startsWithZero = true;
				}
				else if (startsWithZero) {
					return null;
				}
				if (digits >= 3) {
					return null;
				}
				value = value * 10 + (c - '0');
				if (value > 255) {
					return null;
				}
				digits++;
			}
			else {
				return null;
			}
		}
		if (digits == 0 || octetIndex != 3) {
			return null;
		}
		bytes[3] = (byte) value;
		return bytes;
	}

	private static String formatRfc5952Ipv6(byte[] bytes) {
		int[] hextets = new int[8];
		for (int i = 0; i < 8; i++) {
			hextets[i] = ((bytes[i * 2] & 0xFF) << 8) | (bytes[i * 2 + 1] & 0xFF);
		}
		int bestStart = -1;
		int bestLen = 0;
		int curStart = -1;
		int curLen = 0;
		for (int i = 0; i < 8; i++) {
			if (hextets[i] == 0) {
				if (curStart < 0) {
					curStart = i;
					curLen = 1;
				}
				else {
					curLen++;
				}
				if (curLen > bestLen) {
					bestStart = curStart;
					bestLen = curLen;
				}
			}
			else {
				curStart = -1;
				curLen = 0;
			}
		}
		if (bestLen < 2) {
			bestStart = -1;
		}
		StringBuilder sb = new StringBuilder(39);
		for (int i = 0; i < 8; i++) {
			if (bestStart >= 0 && i == bestStart) {
				sb.append("::");
				i += bestLen - 1;
				continue;
			}
			if (i > 0 && sb.charAt(sb.length() - 1) != ':') {
				sb.append(':');
			}
			sb.append(Integer.toHexString(hextets[i]));
		}
		return sb.toString();
	}

	public static ValidationResult validate(String raw) {
		if (raw == null || raw.isBlank()) {
			return new ValidationResult(true, false, List.of(), "");
		}
		if (raw.length() > MAX_ALLOWLIST_LENGTH) {
			return new ValidationResult(false, true, List.of(), "");
		}
		String[] tokens = raw.split("[\\r\\n,]+");
		List<String> validTokens = new ArrayList<>();
		List<String> invalidEntries = new ArrayList<>();
		for (String rawToken : tokens) {
			String token = rawToken.trim();
			if (token.isEmpty()) {
				continue;
			}
			CidrEntry parsed = parseEntry(token);
			if (parsed == null) {
				invalidEntries.add(token);
			}
			else {
				validTokens.add(token);
			}
		}
		boolean valid = invalidEntries.isEmpty();
		String normalized = valid ? String.join("\n", validTokens) : "";
		return new ValidationResult(valid, false, List.copyOf(invalidEntries), normalized);
	}

	public static IpAllowListMatcher parse(String raw) {
		ValidationResult result = validate(raw);
		if (result.tooLong()) {
			throw new IllegalArgumentException("IP allowlist must not exceed " + MAX_ALLOWLIST_LENGTH + " characters");
		}
		if (!result.valid()) {
			throw new IllegalArgumentException("Invalid IP or CIDR entry: " + String.join(", ", result.invalidEntries()));
		}
		if (result.normalized().isEmpty()) {
			return EMPTY;
		}
		return parseLenient(result.normalized());
	}

	public static IpAllowListMatcher parseLenient(String raw) {
		if (raw == null || raw.isBlank()) {
			return EMPTY;
		}
		String[] tokens = raw.split("[\\r\\n,]+");
		List<CidrEntry> entries = new ArrayList<>();
		for (String rawToken : tokens) {
			String token = rawToken.trim();
			if (token.isEmpty()) {
				continue;
			}
			CidrEntry parsed = parseEntry(token);
			if (parsed != null) {
				entries.add(parsed);
			}
		}
		return entries.isEmpty() ? EMPTY : new IpAllowListMatcher(List.copyOf(entries));
	}

	private static CidrEntry parseEntry(String token) {
		if (token == null || token.isEmpty()) {
			return null;
		}
		// Reject brackets, zone IDs, and internal whitespace in allowlist rules.
		for (int i = 0; i < token.length(); i++) {
			char c = token.charAt(i);
			if (c == '[' || c == ']' || c == '%' || Character.isWhitespace(c)) {
				return null;
			}
		}

		String ipPart;
		String prefixPart = null;
		int slashIdx = token.indexOf('/');
		if (slashIdx >= 0) {
			if (token.indexOf('/', slashIdx + 1) >= 0) {
				return null;
			}
			ipPart = token.substring(0, slashIdx);
			prefixPart = token.substring(slashIdx + 1);
			if (ipPart.isEmpty() || prefixPart.isEmpty()) {
				return null;
			}
		}
		else {
			ipPart = token;
		}

		if (ipPart.indexOf(':') < 0) {
			byte[] ipv4 = parseStrictIpv4Bytes(ipPart);
			if (ipv4 == null) {
				return null;
			}
			int prefix = 32;
			if (prefixPart != null) {
				prefix = parsePrefix(prefixPart, 0, 32);
				if (prefix < 0) {
					return null;
				}
			}
			return new CidrEntry(ipv4, prefix);
		}

		InetAddress addr;
		try {
			addr = InetAddress.ofLiteral(ipPart);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}

		if (addr instanceof Inet6Address) {
			int prefix = 128;
			if (prefixPart != null) {
				prefix = parsePrefix(prefixPart, 0, 128);
				if (prefix < 0) {
					return null;
				}
			}
			return new CidrEntry(addr.getAddress(), prefix);
		}

		if (addr instanceof Inet4Address) {
			// IPv4-mapped IPv6 literal (e.g. ::ffff:192.0.2.1 or ::ffff:192.0.2.0/120).
			int prefix = 32;
			if (prefixPart != null) {
				int v6Prefix = parsePrefix(prefixPart, 96, 128);
				if (v6Prefix < 0) {
					return null;
				}
				prefix = v6Prefix - 96;
			}
			return new CidrEntry(addr.getAddress(), prefix);
		}

		return null;
	}

	private static byte[] parseClientAddressBytes(String clientIp) {
		String trimmed = clientIp.trim();
		if (trimmed.isEmpty()) {
			return null;
		}
		if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length() > 2) {
			trimmed = trimmed.substring(1, trimmed.length() - 1);
		}
		int zoneIdx = trimmed.indexOf('%');
		if (zoneIdx >= 0) {
			trimmed = trimmed.substring(0, zoneIdx);
		}
		if (trimmed.isEmpty()) {
			return null;
		}
		if (trimmed.indexOf(':') < 0) {
			return parseStrictIpv4Bytes(trimmed);
		}
		try {
			return InetAddress.ofLiteral(trimmed).getAddress();
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	private static byte[] parseStrictIpv4Bytes(String ipPart) {
		if (ipPart.isEmpty()) {
			return null;
		}
		byte[] bytes = new byte[4];
		int octetIndex = 0;
		int value = 0;
		int digits = 0;
		for (int i = 0; i < ipPart.length(); i++) {
			char c = ipPart.charAt(i);
			if (c == '.') {
				if (digits == 0 || octetIndex >= 3) {
					return null;
				}
				bytes[octetIndex++] = (byte) value;
				value = 0;
				digits = 0;
			}
			else if (c >= '0' && c <= '9') {
				if (digits >= 3) {
					return null;
				}
				value = value * 10 + (c - '0');
				if (value > 255) {
					return null;
				}
				digits++;
			}
			else {
				return null;
			}
		}
		if (digits == 0 || octetIndex != 3) {
			return null;
		}
		bytes[3] = (byte) value;
		return bytes;
	}

	private static int parsePrefix(String raw, int min, int max) {
		if (raw.isEmpty() || raw.length() > 3) {
			return -1;
		}
		int value = 0;
		for (int i = 0; i < raw.length(); i++) {
			char c = raw.charAt(i);
			if (c < '0' || c > '9') {
				return -1;
			}
			value = value * 10 + (c - '0');
		}
		if (value < min || value > max) {
			return -1;
		}
		return value;
	}

	private record CidrEntry(byte[] networkBytes, int prefixLength) {

		boolean matches(byte[] candidateBytes) {
			if (candidateBytes.length != this.networkBytes.length) {
				return false;
			}
			int fullBytes = this.prefixLength / 8;
			for (int i = 0; i < fullBytes; i++) {
				if (candidateBytes[i] != this.networkBytes[i]) {
					return false;
				}
			}
			int remainingBits = this.prefixLength % 8;
			if (remainingBits > 0) {
				int mask = (0xFF << (8 - remainingBits)) & 0xFF;
				if ((candidateBytes[fullBytes] & mask) != (this.networkBytes[fullBytes] & mask)) {
					return false;
				}
			}
			return true;
		}

	}

	public record ValidationResult(
			boolean valid,
			boolean tooLong,
			List<String> invalidEntries,
			String normalized
	) {
	}

}
