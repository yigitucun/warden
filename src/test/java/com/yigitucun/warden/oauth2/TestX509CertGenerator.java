package com.yigitucun.warden.oauth2;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import javax.security.auth.x500.X500Principal;

/**
 * Pure-JDK minimal DER X.509 v3 self-signed / CA-signed test certificate generator
 * (zero extra test dependencies, Java 25 compatible).
 */
final class TestX509CertGenerator {

	private static final DateTimeFormatter GENERALIZED_TIME =
			DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC);

	private TestX509CertGenerator() {
	}

	record GeneratedCert(X509Certificate certificate, KeyPair keyPair, String pem) {
	}

	static GeneratedCert generateEcSelfSigned(String subjectDn, Instant notBefore, Instant notAfter) throws Exception {
		KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
		kpg.initialize(new ECGenParameterSpec("secp256r1"));
		KeyPair keyPair = kpg.generateKeyPair();
		X500Principal principal = new X500Principal(subjectDn);
		X509Certificate cert = buildCertificate(principal, principal, keyPair.getPublic(), keyPair.getPrivate(), notBefore, notAfter);
		return new GeneratedCert(cert, keyPair, toPem(cert));
	}

	static GeneratedCert generateEcIssuedBy(
			String subjectDn,
			GeneratedCert issuer,
			Instant notBefore,
			Instant notAfter
	) throws Exception {
		KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
		kpg.initialize(new ECGenParameterSpec("secp256r1"));
		KeyPair keyPair = kpg.generateKeyPair();
		X500Principal subject = new X500Principal(subjectDn);
		X509Certificate cert = buildCertificate(
				subject,
				issuer.certificate().getSubjectX500Principal(),
				keyPair.getPublic(),
				issuer.keyPair().getPrivate(),
				notBefore,
				notAfter
		);
		return new GeneratedCert(cert, keyPair, toPem(cert));
	}

	private static X509Certificate buildCertificate(
			X500Principal subject,
			X500Principal issuer,
			PublicKey subjectPublicKey,
			PrivateKey signingKey,
			Instant notBefore,
			Instant notAfter
	) throws Exception {
		// ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
		byte[] algId = derSequence(derOid(new int[] { 1, 2, 840, 10045, 4, 3, 2 }));
		byte[] version = derExplicit(0, derInteger(BigInteger.valueOf(2))); // v3
		byte[] serial = derInteger(BigInteger.valueOf(System.nanoTime() & Long.MAX_VALUE).add(BigInteger.ONE));
		byte[] validity = derSequence(derGeneralizedTime(notBefore), derGeneralizedTime(notAfter));

		byte[] tbs = derSequence(
				version,
				serial,
				algId,
				issuer.getEncoded(),
				validity,
				subject.getEncoded(),
				subjectPublicKey.getEncoded()
		);

		Signature sig = Signature.getInstance("SHA256withECDSA");
		sig.initSign(signingKey);
		sig.update(tbs);
		byte[] signatureBytes = sig.sign();

		byte[] fullCert = derSequence(tbs, algId, derBitString(signatureBytes));
		CertificateFactory cf = CertificateFactory.getInstance("X.509");
		return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(fullCert));
	}

	private static String toPem(X509Certificate cert) throws Exception {
		String b64 = Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(cert.getEncoded());
		return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----";
	}

	private static byte[] derSequence(byte[]... items) {
		return derWrap(0x30, concat(items));
	}

	private static byte[] derExplicit(int tagNumber, byte[] content) {
		return derWrap(0xA0 | tagNumber, content);
	}

	private static byte[] derInteger(BigInteger value) {
		return derWrap(0x02, value.toByteArray());
	}

	private static byte[] derBitString(byte[] content) {
		byte[] withUnusedBits = new byte[content.length + 1];
		withUnusedBits[0] = 0;
		System.arraycopy(content, 0, withUnusedBits, 1, content.length);
		return derWrap(0x03, withUnusedBits);
	}

	private static byte[] derGeneralizedTime(Instant instant) {
		byte[] bytes = GENERALIZED_TIME.format(instant).getBytes(StandardCharsets.US_ASCII);
		return derWrap(0x18, bytes);
	}

	private static byte[] derOid(int[] arcs) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(arcs[0] * 40 + arcs[1]);
		for (int i = 2; i < arcs.length; i++) {
			int value = arcs[i];
			List<Integer> bytes = new ArrayList<>();
			bytes.add(value & 0x7F);
			value >>>= 7;
			while (value > 0) {
				bytes.add((value & 0x7F) | 0x80);
				value >>>= 7;
			}
			for (int j = bytes.size() - 1; j >= 0; j--) {
				out.write(bytes.get(j));
			}
		}
		return derWrap(0x06, out.toByteArray());
	}

	private static byte[] derWrap(int tag, byte[] content) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(tag);
		int len = content.length;
		if (len < 128) {
			out.write(len);
		}
		else {
			byte[] lenBytes = BigInteger.valueOf(len).toByteArray();
			int start = (lenBytes.length > 1 && lenBytes[0] == 0) ? 1 : 0;
			int count = lenBytes.length - start;
			out.write(0x80 | count);
			out.write(lenBytes, start, count);
		}
		out.writeBytes(content);
		return out.toByteArray();
	}

	private static byte[] concat(byte[]... items) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (byte[] item : items) {
			out.writeBytes(item);
		}
		return out.toByteArray();
	}

}
