package com.yigitucun.warden.jwk.application;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Service;

@Service
public class KeyEncryptionService {

	private static final Logger log = LoggerFactory.getLogger(KeyEncryptionService.class);

	private static final String ALGORITHM = "AES";
	private static final String TRANSFORMATION = "AES/GCM/NoPadding";
	private static final String VERSION_PREFIX = "v1:";
	private static final int MASTER_KEY_LENGTH_BYTES = 32;
	private static final int GCM_IV_LENGTH_BYTES = 12;
	private static final int GCM_TAG_LENGTH_BITS = 128;
	private static final int GCM_TAG_LENGTH_BYTES = GCM_TAG_LENGTH_BITS / 8;
	private static final Profiles NON_PROD_PROFILES = Profiles.of("dev", "test");

	private final SecretKey masterKey;
	private final SecureRandom secureRandom;

	@Autowired
	public KeyEncryptionService(
			@Value("${warden.security.master-key:}") String masterKeyBase64,
			Environment environment
	) {
		this(resolveMasterKey(masterKeyBase64, environment), new SecureRandom());
	}

	KeyEncryptionService(byte[] rawMasterKey) {
		this(rawMasterKey, new SecureRandom());
	}

	KeyEncryptionService(byte[] rawMasterKey, SecureRandom secureRandom) {
		if (rawMasterKey == null || rawMasterKey.length != MASTER_KEY_LENGTH_BYTES) {
			throw new IllegalArgumentException(
					"Master key must be exactly " + MASTER_KEY_LENGTH_BYTES + " bytes (256 bits)");
		}
		this.masterKey = new SecretKeySpec(rawMasterKey.clone(), ALGORITHM);
		this.secureRandom = secureRandom;
	}

	public String encrypt(String plaintext) {
		if (plaintext == null || plaintext.isBlank()) {
			throw new IllegalArgumentException("Plaintext must not be blank");
		}
		try {
			byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
			secureRandom.nextBytes(iv);

			Cipher cipher = Cipher.getInstance(TRANSFORMATION);
			cipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
			byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

			byte[] combined = new byte[iv.length + ciphertext.length];
			System.arraycopy(iv, 0, combined, 0, iv.length);
			System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);

			return VERSION_PREFIX + Base64.getEncoder().encodeToString(combined);
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to encrypt key material", ex);
		}
	}

	public String decrypt(String encryptedValue) {
		if (encryptedValue == null || encryptedValue.isBlank()) {
			throw new IllegalArgumentException("Encrypted value must not be blank");
		}
		if (!encryptedValue.startsWith(VERSION_PREFIX)) {
			throw new IllegalStateException("Unsupported encrypted key format");
		}

		byte[] combined;
		try {
			combined = Base64.getDecoder().decode(encryptedValue.substring(VERSION_PREFIX.length()));
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalStateException("Failed to decode encrypted key material", ex);
		}

		if (combined.length <= GCM_IV_LENGTH_BYTES + GCM_TAG_LENGTH_BYTES) {
			throw new IllegalStateException("Encrypted key payload is truncated");
		}

		try {
			Cipher cipher = Cipher.getInstance(TRANSFORMATION);
			GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, combined, 0, GCM_IV_LENGTH_BYTES);
			cipher.init(Cipher.DECRYPT_MODE, masterKey, spec);
			byte[] plaintext = cipher.doFinal(combined, GCM_IV_LENGTH_BYTES, combined.length - GCM_IV_LENGTH_BYTES);
			return new String(plaintext, StandardCharsets.UTF_8);
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to decrypt key material", ex);
		}
	}

	private static byte[] resolveMasterKey(String masterKeyBase64, Environment environment) {
		if (masterKeyBase64 != null && !masterKeyBase64.isBlank()) {
			byte[] decoded;
			try {
				decoded = Base64.getDecoder().decode(masterKeyBase64.trim());
			}
			catch (IllegalArgumentException ex) {
				throw new IllegalStateException("Property 'warden.security.master-key' must be valid Base64", ex);
			}
			if (decoded.length != MASTER_KEY_LENGTH_BYTES) {
				throw new IllegalStateException(
						"Property 'warden.security.master-key' must decode to exactly "
								+ MASTER_KEY_LENGTH_BYTES + " bytes (256 bits), got " + decoded.length + " bytes");
			}
			return decoded;
		}

		if (environment != null && environment.acceptsProfiles(NON_PROD_PROFILES)) {
			log.warn("Property 'warden.security.master-key' is not configured; generating an ephemeral in-memory master key for dev/test use");
			byte[] ephemeralKey = new byte[MASTER_KEY_LENGTH_BYTES];
			new SecureRandom().nextBytes(ephemeralKey);
			return ephemeralKey;
		}

		throw new IllegalStateException(
				"Property 'warden.security.master-key' (WARDEN_SECURITY_MASTER_KEY) must be configured with a Base64-encoded 32-byte key");
	}

}
