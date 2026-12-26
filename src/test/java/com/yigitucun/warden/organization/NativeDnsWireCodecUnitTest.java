package com.yigitucun.warden.organization;

import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;

import com.yigitucun.warden.organization.application.OrganizationDomainValidator;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.infrastructure.NativeDnsTxtResolver;
import com.yigitucun.warden.organization.infrastructure.NativeDnsTxtResolver.DnsResponse;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class NativeDnsWireCodecUnitTest {

	@Test
	void encodeTxtQueryWritesStandardRfc1035HeaderAndQuestion() {
		byte[] query = NativeDnsTxtResolver.encodeTxtQuery(0x1A2B, "_warden-verify.Acme.EXAMPLE.");

		assertThat(readU16(query, 0)).isEqualTo(0x1A2B); // ID
		assertThat(readU16(query, 2)).isEqualTo(0x0100); // RD=1
		assertThat(readU16(query, 4)).isEqualTo(1);      // QDCOUNT
		assertThat(readU16(query, 6)).isEqualTo(0);      // ANCOUNT
		assertThat(readU16(query, 8)).isEqualTo(0);      // NSCOUNT
		assertThat(readU16(query, 10)).isEqualTo(0);     // ARCOUNT

		int pos = 12;
		assertThat(readLabel(query, pos)).isEqualTo("_warden-verify");
		pos += 1 + "_warden-verify".length();
		assertThat(readLabel(query, pos)).isEqualTo("acme");
		pos += 1 + "acme".length();
		assertThat(readLabel(query, pos)).isEqualTo("example");
		pos += 1 + "example".length();
		assertThat(query[pos]).isEqualTo((byte) 0);
		pos++;
		assertThat(readU16(query, pos)).isEqualTo(NativeDnsTxtResolver.TYPE_TXT);
		assertThat(readU16(query, pos + 2)).isEqualTo(NativeDnsTxtResolver.CLASS_IN);
		assertThat(pos + 4).isEqualTo(query.length);
	}

	@Test
	void decodeTxtResponseConcatenatesMultiChunkStringsAndFollowsCompressionPointers() {
		ByteArrayOutputStream pkt = new ByteArrayOutputStream();
		// Header: ID=0x4242, QR=1, AA=1, RCODE=0, QD=1, AN=3, NS=0, AR=0
		writeU16(pkt, 0x4242);
		writeU16(pkt, 0x8400);
		writeU16(pkt, 1);
		writeU16(pkt, 3);
		writeU16(pkt, 0);
		writeU16(pkt, 0);

		// Question at offset 12: _warden-verify.example.com TXT IN
		int qnameOffset = pkt.size();
		writeName(pkt, "_warden-verify.example.com");
		writeU16(pkt, NativeDnsTxtResolver.TYPE_TXT);
		writeU16(pkt, NativeDnsTxtResolver.CLASS_IN);

		// Answer 1: compressed pointer to qnameOffset, multi-chunk TXT record
		writeU16(pkt, 0xC000 | qnameOffset);
		writeU16(pkt, NativeDnsTxtResolver.TYPE_TXT);
		writeU16(pkt, NativeDnsTxtResolver.CLASS_IN);
		writeU32(pkt, 300);
		byte[] part1 = "warden-site-verification=".getBytes(StandardCharsets.UTF_8);
		byte[] part2 = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);
		writeU16(pkt, 1 + part1.length + 1 + part2.length);
		pkt.write(part1.length);
		pkt.writeBytes(part1);
		pkt.write(part2.length);
		pkt.writeBytes(part2);

		// Answer 2: non-TXT (A record) should be ignored
		writeU16(pkt, 0xC000 | qnameOffset);
		writeU16(pkt, 1); // A
		writeU16(pkt, NativeDnsTxtResolver.CLASS_IN);
		writeU32(pkt, 60);
		writeU16(pkt, 4);
		pkt.writeBytes(new byte[] { 127, 0, 0, 1 });

		// Answer 3: single-chunk TXT with plain string
		writeU16(pkt, 0xC000 | qnameOffset);
		writeU16(pkt, NativeDnsTxtResolver.TYPE_TXT);
		writeU16(pkt, NativeDnsTxtResolver.CLASS_IN);
		writeU32(pkt, 300);
		byte[] other = "v=spf1 -all".getBytes(StandardCharsets.UTF_8);
		writeU16(pkt, 1 + other.length);
		pkt.write(other.length);
		pkt.writeBytes(other);

		byte[] raw = pkt.toByteArray();
		DnsResponse response = NativeDnsTxtResolver.decodeTxtResponse(raw, raw.length, 0x4242);

		assertThat(response.transactionId()).isEqualTo(0x4242);
		assertThat(response.rcode()).isEqualTo(NativeDnsTxtResolver.RCODE_NOERROR);
		assertThat(response.truncated()).isFalse();
		assertThat(response.txtRecords())
				.containsExactly("warden-site-verification=0123456789abcdef", "v=spf1 -all");
	}

	@Test
	void decodeTxtResponseRejectsCompressionPointerLoop() {
		ByteArrayOutputStream pkt = new ByteArrayOutputStream();
		writeU16(pkt, 0x0001);
		writeU16(pkt, 0x8000);
		writeU16(pkt, 1);
		writeU16(pkt, 0);
		writeU16(pkt, 0);
		writeU16(pkt, 0);
		// Self-referencing pointer at offset 12 -> 12
		writeU16(pkt, 0xC00C);
		writeU16(pkt, NativeDnsTxtResolver.TYPE_TXT);
		writeU16(pkt, NativeDnsTxtResolver.CLASS_IN);

		byte[] raw = pkt.toByteArray();
		assertThatThrownBy(() -> NativeDnsTxtResolver.decodeTxtResponse(raw, raw.length, 0x0001))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("hop limit");
	}

	@Test
	void decodeTxtResponseDetectsTruncationFlagAndErrorRcodes() {
		ByteArrayOutputStream tcPacket = new ByteArrayOutputStream();
		writeU16(tcPacket, 0x0077);
		writeU16(tcPacket, 0x8200); // QR=1, TC=1
		writeU16(tcPacket, 1);
		writeU16(tcPacket, 0);
		writeU16(tcPacket, 0);
		writeU16(tcPacket, 0);
		byte[] tcBytes = tcPacket.toByteArray();

		DnsResponse tcResponse = NativeDnsTxtResolver.decodeTxtResponse(tcBytes, tcBytes.length, 0x0077);
		assertThat(tcResponse.truncated()).isTrue();
		assertThat(tcResponse.txtRecords()).isEmpty();

		ByteArrayOutputStream nxPacket = new ByteArrayOutputStream();
		writeU16(nxPacket, 0x0088);
		writeU16(nxPacket, 0x8003); // QR=1, RCODE=3 (NXDOMAIN)
		writeU16(nxPacket, 1);
		writeU16(nxPacket, 0);
		writeU16(nxPacket, 0);
		writeU16(nxPacket, 0);
		byte[] nxBytes = nxPacket.toByteArray();

		DnsResponse nxResponse = NativeDnsTxtResolver.decodeTxtResponse(nxBytes, nxBytes.length, 0x0088);
		assertThat(nxResponse.truncated()).isFalse();
		assertThat(nxResponse.rcode()).isEqualTo(NativeDnsTxtResolver.RCODE_NXDOMAIN);
		assertThat(nxResponse.txtRecords()).isEmpty();
	}

	@Test
	void decodeTxtResponseRejectsIdMismatchAndNonResponse() {
		byte[] badId = new byte[] {
				0x00, 0x02, (byte) 0x80, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00
		};
		assertThatThrownBy(() -> NativeDnsTxtResolver.decodeTxtResponse(badId, badId.length, 0x0001))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("transaction ID");

		byte[] notResponse = new byte[] {
				0x00, 0x01, 0x01, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00
		};
		assertThatThrownBy(() -> NativeDnsTxtResolver.decodeTxtResponse(notResponse, notResponse.length, 0x0001))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("not a response");
	}

	@Test
	void parseResolvConfParsesNumericNameserversAndIgnoresCommentsAndHostnames() {
		String resolv = """
				# Generated by container runtime
				search cluster.local
				nameserver 127.0.0.11 # docker dns
				nameserver 1.1.1.1
				nameserver ::1
				nameserver invalid.hostname.example
				; semicolon comment
				nameserver 8.8.8.8
				""";
		List<InetSocketAddress> servers = NativeDnsTxtResolver.parseResolvConf(resolv);
		assertThat(servers)
				.extracting(s -> s.getAddress().getHostAddress())
				.containsExactly("127.0.0.11", "1.1.1.1", "0:0:0:0:0:0:0:1", "8.8.8.8");
	}

	@Test
	void domainValidatorNormalizesAndRejectsUnsafeInputs() {
		assertThat(OrganizationDomainValidator.normalize("  Acme.EXAMPLE.com. ")).isEqualTo("acme.example.com");
		assertThat(OrganizationDomainValidator.normalize("bücher.example")).isEqualTo("xn--bcher-kva.example");
		assertThat(OrganizationDomainValidator.extractDomainFromEmail("Alice@Acme.Example. "))
				.contains("acme.example");
		assertThat(OrganizationDomainValidator.extractDomainFromEmail("not-an-email")).isEmpty();
		assertThat(OrganizationDomainValidator.extractDomainFromEmail("alice@localhost")).isEmpty();

		List<String> invalid = List.of(
				"",
				"   ",
				"localhost",
				"app.localhost",
				"singlelabel",
				"192.168.1.1",
				"127.1",
				"0x7f000001",
				"::1",
				"[::1]",
				"https://acme.example",
				"acme.example/path",
				"acme.example?x=1",
				"*.acme.example",
				"user@acme.example",
				"-bad.example.com",
				"bad-.example.com",
				"bad..example.com",
				"a".repeat(250) + ".com"
		);
		for (String candidate : invalid) {
			assertThatThrownBy(() -> OrganizationDomainValidator.normalize(candidate))
					.as("Expected rejection for '%s'", candidate)
					.isInstanceOf(OrganizationValidationException.class);
		}
	}

	private static int readU16(byte[] data, int offset) {
		return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
	}

	private static String readLabel(byte[] data, int offset) {
		int len = data[offset] & 0xFF;
		return new String(data, offset + 1, len, StandardCharsets.US_ASCII);
	}

	private static void writeU16(ByteArrayOutputStream out, int value) {
		out.write((value >>> 8) & 0xFF);
		out.write(value & 0xFF);
	}

	private static void writeU32(ByteArrayOutputStream out, int value) {
		out.write((value >>> 24) & 0xFF);
		out.write((value >>> 16) & 0xFF);
		out.write((value >>> 8) & 0xFF);
		out.write(value & 0xFF);
	}

	private static void writeName(ByteArrayOutputStream out, String name) {
		for (String label : name.split("\\.")) {
			byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
			out.write(bytes.length);
			out.writeBytes(bytes);
		}
		out.write(0);
	}

}
