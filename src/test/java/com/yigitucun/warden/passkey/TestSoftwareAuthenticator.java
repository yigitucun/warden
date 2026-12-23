package com.yigitucun.warden.passkey;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECPoint;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.webauthn4j.converter.util.ObjectConverter;

/**
 * Software WebAuthn authenticator for tests that generates real ECDSA P-256 (ES256) key pairs,
 * authentic CBOR COSE public keys, CBOR attestationObject / authenticatorData structures,
 * and genuine SHA256withECDSA signatures.
 */
public final class TestSoftwareAuthenticator {

	private static final int FLAG_UP = 0x01;
	private static final int FLAG_UV = 0x04;
	private static final int FLAG_BE = 0x08;
	private static final int FLAG_BS = 0x10;
	private static final int FLAG_AT = 0x40;

	private static final SecureRandom RANDOM = new SecureRandom();
	private static final ObjectConverter OBJECT_CONVERTER = new ObjectConverter();

	private final KeyPair keyPair;
	private final byte[] credentialId;
	private final UUID aaguid;
	private final List<String> transports;
	private final boolean backupEligible;
	private boolean backupState;
	private long signCount;

	public TestSoftwareAuthenticator() {
		this(UUID.fromString("00112233-4455-6677-8899-aabbccddeeff"), List.of("internal", "hybrid"), true, true, 0L);
	}

	public TestSoftwareAuthenticator(
			UUID aaguid,
			List<String> transports,
			boolean backupEligible,
			boolean backupState,
			long initialSignCount
	) {
		this.keyPair = generateEs256KeyPair();
		this.credentialId = new byte[32];
		RANDOM.nextBytes(this.credentialId);
		this.aaguid = aaguid;
		this.transports = transports == null ? List.of() : List.copyOf(transports);
		this.backupEligible = backupEligible;
		this.backupState = backupState;
		this.signCount = initialSignCount;
	}

	public byte[] credentialId() {
		return this.credentialId.clone();
	}

	public String credentialIdBase64Url() {
		return base64Url(this.credentialId);
	}

	public long signCount() {
		return this.signCount;
	}

	public void setSignCount(long signCount) {
		this.signCount = signCount;
	}

	public void setBackupState(boolean backupState) {
		this.backupState = backupState;
	}

	public String createRegistrationResponseJson(String rpId, String origin, String challengeBase64Url) {
		return createRegistrationResponseJson(rpId, origin, challengeBase64Url, true);
	}

	public String createRegistrationResponseJson(
			String rpId,
			String origin,
			String challengeBase64Url,
			boolean userVerified
	) {
		byte[] clientDataJson = buildClientDataJson("webauthn.create", challengeBase64Url, origin);
		byte[] cosePublicKey = encodeEs256CosePublicKey((ECPublicKey) this.keyPair.getPublic());
		byte[] authData = buildRegistrationAuthenticatorData(rpId, userVerified, this.signCount, cosePublicKey);
		byte[] attestationObject = encodeNoneAttestationObject(authData);

		Map<String, Object> response = new LinkedHashMap<>();
		response.put("clientDataJSON", base64Url(clientDataJson));
		response.put("attestationObject", base64Url(attestationObject));
		if (!this.transports.isEmpty()) {
			response.put("transports", this.transports);
		}

		Map<String, Object> payload = new LinkedHashMap<>();
		payload.put("id", credentialIdBase64Url());
		payload.put("rawId", credentialIdBase64Url());
		payload.put("type", "public-key");
		payload.put("response", response);
		payload.put("clientExtensionResults", Map.of());

		return OBJECT_CONVERTER.getJsonMapper().writeValueAsString(payload);
	}

	public String createAuthenticationResponseJson(
			String rpId,
			String origin,
			String challengeBase64Url,
			byte[] userHandle,
			boolean userVerified,
			long signCountToUse
	) {
		byte[] clientDataJson = buildClientDataJson("webauthn.get", challengeBase64Url, origin);
		byte[] authData = buildAssertionAuthenticatorData(rpId, userVerified, signCountToUse);
		byte[] clientDataHash = sha256(clientDataJson);
		byte[] signedData = concat(authData, clientDataHash);
		byte[] signature = signEs256(signedData);

		Map<String, Object> response = new LinkedHashMap<>();
		response.put("authenticatorData", base64Url(authData));
		response.put("clientDataJSON", base64Url(clientDataJson));
		response.put("signature", base64Url(signature));
		if (userHandle != null) {
			response.put("userHandle", base64Url(userHandle));
		}

		Map<String, Object> payload = new LinkedHashMap<>();
		payload.put("id", credentialIdBase64Url());
		payload.put("rawId", credentialIdBase64Url());
		payload.put("type", "public-key");
		payload.put("response", response);
		payload.put("clientExtensionResults", Map.of());

		return OBJECT_CONVERTER.getJsonMapper().writeValueAsString(payload);
	}

	private byte[] buildRegistrationAuthenticatorData(
			String rpId,
			boolean userVerified,
			long counter,
			byte[] cosePublicKey
	) {
		byte[] rpIdHash = sha256(rpId.getBytes(StandardCharsets.UTF_8));
		int flags = FLAG_UP | FLAG_AT;
		if (userVerified) {
			flags |= FLAG_UV;
		}
		if (this.backupEligible) {
			flags |= FLAG_BE;
		}
		if (this.backupState) {
			flags |= FLAG_BS;
		}

		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.writeBytes(rpIdHash);
		out.write(flags);
		out.writeBytes(uint32Bytes(counter));
		out.writeBytes(uuidBytes(this.aaguid));
		out.write((this.credentialId.length >> 8) & 0xFF);
		out.write(this.credentialId.length & 0xFF);
		out.writeBytes(this.credentialId);
		out.writeBytes(cosePublicKey);
		return out.toByteArray();
	}

	private byte[] buildAssertionAuthenticatorData(String rpId, boolean userVerified, long counter) {
		byte[] rpIdHash = sha256(rpId.getBytes(StandardCharsets.UTF_8));
		int flags = FLAG_UP;
		if (userVerified) {
			flags |= FLAG_UV;
		}
		if (this.backupEligible) {
			flags |= FLAG_BE;
		}
		if (this.backupState) {
			flags |= FLAG_BS;
		}

		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.writeBytes(rpIdHash);
		out.write(flags);
		out.writeBytes(uint32Bytes(counter));
		return out.toByteArray();
	}

	private static byte[] buildClientDataJson(String type, String challengeBase64Url, String origin) {
		Map<String, Object> clientData = new LinkedHashMap<>();
		clientData.put("type", type);
		clientData.put("challenge", challengeBase64Url);
		clientData.put("origin", origin);
		clientData.put("crossOrigin", false);
		return OBJECT_CONVERTER.getJsonMapper().writeValueAsBytes(clientData);
	}

	private static byte[] encodeEs256CosePublicKey(ECPublicKey publicKey) {
		ECPoint w = publicKey.getW();
		byte[] x = toUnsigned32Bytes(w.getAffineX());
		byte[] y = toUnsigned32Bytes(w.getAffineY());

		Map<Integer, Object> coseKey = new LinkedHashMap<>();
		coseKey.put(1, 2);   // kty: EC2
		coseKey.put(3, -7);  // alg: ES256
		coseKey.put(-1, 1);  // crv: P-256
		coseKey.put(-2, x);  // x
		coseKey.put(-3, y);  // y
		return OBJECT_CONVERTER.getCborMapper().writeValueAsBytes(coseKey);
	}

	private static byte[] encodeNoneAttestationObject(byte[] authData) {
		Map<String, Object> attestation = new LinkedHashMap<>();
		attestation.put("fmt", "none");
		attestation.put("attStmt", Map.of());
		attestation.put("authData", authData);
		return OBJECT_CONVERTER.getCborMapper().writeValueAsBytes(attestation);
	}

	private byte[] signEs256(byte[] data) {
		try {
			Signature sig = Signature.getInstance("SHA256withECDSA");
			sig.initSign(this.keyPair.getPrivate(), RANDOM);
			sig.update(data);
			return sig.sign();
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to sign with ES256", ex);
		}
	}

	private static KeyPair generateEs256KeyPair() {
		try {
			KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
			kpg.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
			return kpg.generateKeyPair();
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to generate EC P-256 key pair", ex);
		}
	}

	private static byte[] toUnsigned32Bytes(BigInteger value) {
		byte[] raw = value.toByteArray();
		byte[] out = new byte[32];
		if (raw.length == 32) {
			return raw;
		}
		if (raw.length > 32) {
			System.arraycopy(raw, raw.length - 32, out, 0, 32);
		}
		else {
			System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
		}
		return out;
	}

	private static byte[] uuidBytes(UUID uuid) {
		if (uuid == null) {
			return new byte[16];
		}
		ByteBuffer buffer = ByteBuffer.allocate(16);
		buffer.putLong(uuid.getMostSignificantBits());
		buffer.putLong(uuid.getLeastSignificantBits());
		return buffer.array();
	}

	private static byte[] uint32Bytes(long value) {
		return new byte[] {
				(byte) ((value >> 24) & 0xFF),
				(byte) ((value >> 16) & 0xFF),
				(byte) ((value >> 8) & 0xFF),
				(byte) (value & 0xFF)
		};
	}

	private static byte[] sha256(byte[] input) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(input);
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("SHA-256 unavailable", ex);
		}
	}

	private static byte[] concat(byte[] a, byte[] b) {
		byte[] out = new byte[a.length + b.length];
		System.arraycopy(a, 0, out, 0, a.length);
		System.arraycopy(b, 0, out, a.length, b.length);
		return out;
	}

	private static String base64Url(byte[] bytes) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

}
