package com.yigitucun.warden.jwk.application;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Service;

/**
 * Keyring-backed AES-256-GCM envelope encryption and HMAC-SHA256 subkey derivation service.
 *
 * <p>Supports zero-downtime master key rotation with:
 * <ul>
 *   <li>Active write key ({@code WARDEN_SECURITY_MASTER_KEY} / {@code WARDEN_SECURITY_MASTER_KEY_FILE})
 *       tagged with {@code WARDEN_SECURITY_MASTER_KEY_ID} (default {@code k1}).</li>
 *   <li>Optional read-only previous keys ({@code WARDEN_SECURITY_PREVIOUS_MASTER_KEYS} /
 *       {@code WARDEN_SECURITY_PREVIOUS_MASTER_KEYS_FILE}).</li>
 *   <li>{@code v2:<keyId>:<base64(12B IV || ciphertext || 16B GCM tag)>} envelopes with mandatory
 *       immutable AAD binding via {@link EncryptionContext}.</li>
 *   <li>Seamless backward-compatible decryption of legacy AAD-less {@code v1:} envelopes across
 *       active and previous keys.</li>
 * </ul>
 */
@Service
public class KeyEncryptionService {

	public static final String DEFAULT_MASTER_KEY_ID = "k1";

	private static final Logger log = LoggerFactory.getLogger(KeyEncryptionService.class);
	private static final String ALGORITHM = "AES";
	private static final String TRANSFORMATION = "AES/GCM/NoPadding";
	private static final String V1_PREFIX = "v1:";
	private static final String V2_PREFIX = "v2:";
	private static final int MASTER_KEY_LENGTH_BYTES = 32;
	private static final int GCM_IV_LENGTH_BYTES = 12;
	private static final int GCM_TAG_LENGTH_BITS = 128;
	private static final int GCM_TAG_LENGTH_BYTES = GCM_TAG_LENGTH_BITS / 8;
	private static final Pattern KEY_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,32}$");
	private static final Profiles NON_PROD_PROFILES = Profiles.of("dev", "test");

	private final String activeKeyId;
	private final SecretKey activeKey;
	private final Map<String, SecretKey> keyringById;
	private final List<SecretKey> orderedKeys;
	private final SecureRandom secureRandom;

	@Autowired
	public KeyEncryptionService(
			@Value("${warden.security.master-key:}") String masterKeyBase64,
			@Value("${warden.security.master-key-file:}") String masterKeyFile,
			@Value("${warden.security.master-key-id:k1}") String masterKeyId,
			@Value("${warden.security.previous-master-keys:}") String previousMasterKeys,
			@Value("${warden.security.previous-master-keys-file:}") String previousMasterKeysFile,
			Environment environment
	) {
		this(
				resolveKeyring(
						masterKeyBase64,
						masterKeyFile,
						masterKeyId,
						previousMasterKeys,
						previousMasterKeysFile,
						environment
				),
				new SecureRandom()
		);
	}

	public KeyEncryptionService(String masterKeyBase64, String masterKeyFile, Environment environment) {
		this(masterKeyBase64, masterKeyFile, DEFAULT_MASTER_KEY_ID, "", "", environment);
	}

	public KeyEncryptionService(String masterKeyBase64, Environment environment) {
		this(masterKeyBase64, "", DEFAULT_MASTER_KEY_ID, "", "", environment);
	}

	KeyEncryptionService(byte[] rawMasterKey) {
		this(DEFAULT_MASTER_KEY_ID, rawMasterKey, Map.of(), new SecureRandom());
	}

	KeyEncryptionService(byte[] rawMasterKey, SecureRandom secureRandom) {
		this(DEFAULT_MASTER_KEY_ID, rawMasterKey, Map.of(), secureRandom);
	}

	public static KeyEncryptionService fromKeyring(
			String activeKeyId,
			byte[] activeKey,
			Map<String, byte[]> previousKeys
	) {
		return new KeyEncryptionService(activeKeyId, activeKey, previousKeys, new SecureRandom());
	}

	KeyEncryptionService(
			String activeKeyId,
			byte[] rawActiveKey,
			Map<String, byte[]> rawPreviousKeys,
			SecureRandom secureRandom
	) {
		this(buildValidatedKeyring(activeKeyId, rawActiveKey, rawPreviousKeys), secureRandom);
	}

	private KeyEncryptionService(ResolvedKeyring keyring, SecureRandom secureRandom) {
		this.activeKeyId = keyring.activeKeyId();
		this.activeKey = keyring.activeKey();
		this.keyringById = keyring.keyringById();
		this.orderedKeys = keyring.orderedKeys();
		this.secureRandom = secureRandom != null ? secureRandom : new SecureRandom();
		log.info(
				"Master keyring initialized (activeKeyId={}, previousKeys={})",
				this.activeKeyId,
				this.orderedKeys.size() - 1
		);
	}

	public String activeKeyId() {
		return this.activeKeyId;
	}

	public int keyringSize() {
		return this.orderedKeys.size();
	}

	public String encrypt(String plaintext, EncryptionContext context) {
		if (plaintext == null || plaintext.isBlank()) {
			throw new IllegalArgumentException("Plaintext must not be blank");
		}
		if (context == null) {
			throw new IllegalArgumentException("Encryption context must not be null");
		}
		try {
			byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
			this.secureRandom.nextBytes(iv);

			Cipher cipher = Cipher.getInstance(TRANSFORMATION);
			cipher.init(Cipher.ENCRYPT_MODE, this.activeKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
			cipher.updateAAD(context.aadBytes());
			byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

			byte[] combined = new byte[iv.length + ciphertext.length];
			System.arraycopy(iv, 0, combined, 0, iv.length);
			System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);

			return V2_PREFIX + this.activeKeyId + ":" + Base64.getEncoder().encodeToString(combined);
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to encrypt key material", ex);
		}
	}

	public String decrypt(String encryptedValue, EncryptionContext context) {
		if (encryptedValue == null || encryptedValue.isBlank()) {
			throw new IllegalArgumentException("Encrypted value must not be blank");
		}
		if (context == null) {
			throw new IllegalArgumentException("Encryption context must not be null");
		}
		if (encryptedValue.startsWith(V2_PREFIX)) {
			return decryptV2(encryptedValue, context);
		}
		if (encryptedValue.startsWith(V1_PREFIX)) {
			return decryptV1(encryptedValue);
		}
		throw new IllegalStateException("Unsupported encrypted key format");
	}

	/**
	 * Returns {@code true} if the value is a recognized {@code v1:} or {@code v2:<keyId>:}
	 * ciphertext envelope, regardless of whether {@code <keyId>} is present in the current keyring.
	 */
	public boolean isEncrypted(@Nullable String value) {
		if (value == null || value.isEmpty()) {
			return false;
		}
		if (value.startsWith(V1_PREFIX) && value.length() > V1_PREFIX.length()) {
			return true;
		}
		return extractV2KeyId(value) != null;
	}

	/**
	 * Returns {@code true} for legacy {@code v1:} envelopes and any {@code v2:<keyId>:}
	 * envelope whose {@code <keyId>} differs from {@link #activeKeyId()}.
	 */
	public boolean needsReencryption(@Nullable String value) {
		if (value == null || value.isBlank()) {
			return false;
		}
		if (value.startsWith(V1_PREFIX) && value.length() > V1_PREFIX.length()) {
			return true;
		}
		String keyId = extractV2KeyId(value);
		if (keyId != null) {
			return !this.activeKeyId.equals(keyId);
		}
		return false;
	}

	/**
	 * Derives a domain-separated 256-bit HMAC-SHA256 subkey from the active master key
	 * without exposing raw AES key bytes.
	 */
	public byte[] deriveActiveSubkey(String purpose) {
		validateSubkeyPurpose(purpose);
		return deriveSubkeyFromKey(this.activeKey, purpose);
	}

	/**
	 * Derives domain-separated 256-bit HMAC-SHA256 verification subkeys across the entire
	 * keyring in priority order (active master key first, followed by previous master keys).
	 */
	public List<byte[]> deriveVerificationSubkeys(String purpose) {
		validateSubkeyPurpose(purpose);
		List<byte[]> subkeys = new ArrayList<>(this.orderedKeys.size());
		for (SecretKey key : this.orderedKeys) {
			subkeys.add(deriveSubkeyFromKey(key, purpose));
		}
		return Collections.unmodifiableList(subkeys);
	}

	/**
	 * Package-private legacy {@code v1:} encryption helper strictly for backward-compatibility tests.
	 */
	String encryptLegacyV1ForTest(String plaintext) {
		if (plaintext == null || plaintext.isBlank()) {
			throw new IllegalArgumentException("Plaintext must not be blank");
		}
		try {
			byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
			this.secureRandom.nextBytes(iv);

			Cipher cipher = Cipher.getInstance(TRANSFORMATION);
			cipher.init(Cipher.ENCRYPT_MODE, this.activeKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
			byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

			byte[] combined = new byte[iv.length + ciphertext.length];
			System.arraycopy(iv, 0, combined, 0, iv.length);
			System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);

			return V1_PREFIX + Base64.getEncoder().encodeToString(combined);
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to encrypt legacy v1 test material", ex);
		}
	}

	private String decryptV2(String encryptedValue, EncryptionContext context) {
		int secondColon = encryptedValue.indexOf(':', V2_PREFIX.length());
		if (secondColon <= V2_PREFIX.length() || secondColon >= encryptedValue.length() - 1) {
			throw new IllegalStateException("Malformed v2 encrypted key format");
		}
		String keyId = encryptedValue.substring(V2_PREFIX.length(), secondColon);
		if (!KEY_ID_PATTERN.matcher(keyId).matches()) {
			throw new IllegalStateException("Invalid key ID in v2 encrypted key format");
		}
		SecretKey key = this.keyringById.get(keyId);
		if (key == null) {
			throw new IllegalStateException("Unknown master key ID '" + keyId + "' for v2 encrypted envelope");
		}

		byte[] combined = decodeEnvelopePayload(encryptedValue.substring(secondColon + 1));
		try {
			Cipher cipher = Cipher.getInstance(TRANSFORMATION);
			GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, combined, 0, GCM_IV_LENGTH_BYTES);
			cipher.init(Cipher.DECRYPT_MODE, key, spec);
			cipher.updateAAD(context.aadBytes());
			byte[] plaintext = cipher.doFinal(combined, GCM_IV_LENGTH_BYTES, combined.length - GCM_IV_LENGTH_BYTES);
			return new String(plaintext, StandardCharsets.UTF_8);
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to decrypt key material", ex);
		}
	}

	private String decryptV1(String encryptedValue) {
		byte[] combined = decodeEnvelopePayload(encryptedValue.substring(V1_PREFIX.length()));
		GeneralSecurityException lastException = null;
		for (SecretKey key : this.orderedKeys) {
			try {
				Cipher cipher = Cipher.getInstance(TRANSFORMATION);
				GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, combined, 0, GCM_IV_LENGTH_BYTES);
				cipher.init(Cipher.DECRYPT_MODE, key, spec);
				byte[] plaintext = cipher.doFinal(combined, GCM_IV_LENGTH_BYTES, combined.length - GCM_IV_LENGTH_BYTES);
				return new String(plaintext, StandardCharsets.UTF_8);
			}
			catch (GeneralSecurityException ex) {
				lastException = ex;
			}
		}
		throw new IllegalStateException("Failed to decrypt key material", lastException);
	}

	private static byte[] decodeEnvelopePayload(String base64Payload) {
		byte[] combined;
		try {
			combined = Base64.getDecoder().decode(base64Payload);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalStateException("Failed to decode encrypted key material", ex);
		}
		if (combined.length <= GCM_IV_LENGTH_BYTES + GCM_TAG_LENGTH_BYTES) {
			throw new IllegalStateException("Encrypted key payload is truncated");
		}
		return combined;
	}

	private static @Nullable String extractV2KeyId(String value) {
		if (!value.startsWith(V2_PREFIX)) {
			return null;
		}
		int secondColon = value.indexOf(':', V2_PREFIX.length());
		if (secondColon <= V2_PREFIX.length() || secondColon >= value.length() - 1) {
			return null;
		}
		String keyId = value.substring(V2_PREFIX.length(), secondColon);
		return KEY_ID_PATTERN.matcher(keyId).matches() ? keyId : null;
	}

	private static void validateSubkeyPurpose(String purpose) {
		if (purpose == null || purpose.isBlank()) {
			throw new IllegalArgumentException("Subkey purpose must not be blank");
		}
	}

	private static byte[] deriveSubkeyFromKey(SecretKey key, String purpose) {
		try {
			Mac mac = Mac.getInstance("HmacSHA256");
			mac.init(new SecretKeySpec(key.getEncoded(), "HmacSHA256"));
			return mac.doFinal(purpose.getBytes(StandardCharsets.UTF_8));
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Failed to derive subkey", ex);
		}
	}

	private static ResolvedKeyring resolveKeyring(
			String masterKeyBase64,
			String masterKeyFile,
			String masterKeyId,
			String previousMasterKeys,
			String previousMasterKeysFile,
			Environment environment
	) {
		String validatedActiveKeyId = validateKeyId(
				masterKeyId,
				"warden.security.master-key-id"
		);
		byte[] rawActiveKey = resolveActiveMasterKey(masterKeyBase64, masterKeyFile, environment);
		Map<String, byte[]> rawPreviousKeys = resolvePreviousMasterKeys(
				validatedActiveKeyId,
				previousMasterKeys,
				previousMasterKeysFile
		);
		return buildValidatedKeyring(validatedActiveKeyId, rawActiveKey, rawPreviousKeys);
	}

	private static ResolvedKeyring buildValidatedKeyring(
			String activeKeyId,
			byte[] rawActiveKey,
			@Nullable Map<String, byte[]> rawPreviousKeys
	) {
		String validatedActiveId = validateKeyId(activeKeyId, "warden.security.master-key-id");
		if (rawActiveKey == null || rawActiveKey.length != MASTER_KEY_LENGTH_BYTES) {
			throw new IllegalArgumentException(
					"Master key must be exactly " + MASTER_KEY_LENGTH_BYTES + " bytes (256 bits)");
		}
		SecretKey activeSecretKey = new SecretKeySpec(rawActiveKey.clone(), ALGORITHM);

		Map<String, SecretKey> byId = new LinkedHashMap<>();
		List<SecretKey> ordered = new ArrayList<>();
		byId.put(validatedActiveId, activeSecretKey);
		ordered.add(activeSecretKey);

		if (rawPreviousKeys != null) {
			for (Map.Entry<String, byte[]> entry : rawPreviousKeys.entrySet()) {
				String prevKeyId = validateKeyId(entry.getKey(), "warden.security.previous-master-keys");
				if (byId.containsKey(prevKeyId)) {
					throw new IllegalStateException(
							"Duplicate master key ID '" + prevKeyId + "' in keyring");
				}
				byte[] rawPrevKey = entry.getValue();
				if (rawPrevKey == null || rawPrevKey.length != MASTER_KEY_LENGTH_BYTES) {
					throw new IllegalArgumentException(
							"Previous master key '" + prevKeyId + "' must be exactly "
									+ MASTER_KEY_LENGTH_BYTES + " bytes (256 bits)");
				}
				SecretKey prevSecretKey = new SecretKeySpec(rawPrevKey.clone(), ALGORITHM);
				byId.put(prevKeyId, prevSecretKey);
				ordered.add(prevSecretKey);
			}
		}

		return new ResolvedKeyring(
				validatedActiveId,
				activeSecretKey,
				Collections.unmodifiableMap(byId),
				Collections.unmodifiableList(ordered)
		);
	}

	private static String validateKeyId(@Nullable String keyId, String propertyName) {
		if (keyId == null || keyId.isEmpty() || !KEY_ID_PATTERN.matcher(keyId).matches()) {
			throw new IllegalStateException(
					"Property '" + propertyName + "' must match [a-zA-Z0-9_-]{1,32} (no ':' or '|' characters)");
		}
		return keyId;
	}

	private static byte[] resolveActiveMasterKey(String masterKeyBase64, String masterKeyFile, Environment environment) {
		boolean hasInlineKey = masterKeyBase64 != null && !masterKeyBase64.isBlank();
		boolean hasKeyFile = masterKeyFile != null && !masterKeyFile.isBlank();

		if (hasInlineKey && hasKeyFile) {
			throw new IllegalStateException(
					"Configure either 'warden.security.master-key' (WARDEN_SECURITY_MASTER_KEY) or "
							+ "'warden.security.master-key-file' (WARDEN_SECURITY_MASTER_KEY_FILE), not both");
		}

		if (hasKeyFile) {
			Path keyPath = Path.of(masterKeyFile.trim());
			String fileContent;
			try {
				fileContent = Files.readString(keyPath, StandardCharsets.UTF_8);
			}
			catch (IOException ex) {
				throw new IllegalStateException(
						"Failed to read 'warden.security.master-key-file' from path: " + keyPath, ex);
			}
			if (fileContent.isBlank()) {
				throw new IllegalStateException(
						"Secret file configured by 'warden.security.master-key-file' must not be empty");
			}
			return decodeAndValidateMasterKey(fileContent, "warden.security.master-key-file");
		}

		if (hasInlineKey) {
			return decodeAndValidateMasterKey(masterKeyBase64, "warden.security.master-key");
		}

		if (environment != null && environment.acceptsProfiles(NON_PROD_PROFILES)) {
			log.warn("Property 'warden.security.master-key' is not configured; generating an ephemeral in-memory master key for dev/test use");
			byte[] ephemeralKey = new byte[MASTER_KEY_LENGTH_BYTES];
			new SecureRandom().nextBytes(ephemeralKey);
			return ephemeralKey;
		}

		throw new IllegalStateException(
				"Property 'warden.security.master-key' (WARDEN_SECURITY_MASTER_KEY) or "
						+ "'warden.security.master-key-file' (WARDEN_SECURITY_MASTER_KEY_FILE) "
						+ "must be configured with a Base64-encoded 32-byte key");
	}

	private static Map<String, byte[]> resolvePreviousMasterKeys(
			String activeKeyId,
			@Nullable String previousMasterKeys,
			@Nullable String previousMasterKeysFile
	) {
		boolean hasInline = previousMasterKeys != null && !previousMasterKeys.isBlank();
		boolean hasFile = previousMasterKeysFile != null && !previousMasterKeysFile.isBlank();

		if (hasInline && hasFile) {
			throw new IllegalStateException(
					"Configure either 'warden.security.previous-master-keys' (WARDEN_SECURITY_PREVIOUS_MASTER_KEYS) or "
							+ "'warden.security.previous-master-keys-file' (WARDEN_SECURITY_PREVIOUS_MASTER_KEYS_FILE), not both");
		}

		if (hasFile) {
			Path keyPath = Path.of(previousMasterKeysFile.trim());
			String fileContent;
			try {
				fileContent = Files.readString(keyPath, StandardCharsets.UTF_8);
			}
			catch (IOException ex) {
				throw new IllegalStateException(
						"Failed to read 'warden.security.previous-master-keys-file' from path: " + keyPath, ex);
			}
			if (fileContent.isBlank()) {
				return Map.of();
			}
			return parsePreviousMasterKeys(
					activeKeyId,
					fileContent,
					"warden.security.previous-master-keys-file",
					true
			);
		}

		if (hasInline) {
			return parsePreviousMasterKeys(
					activeKeyId,
					previousMasterKeys,
					"warden.security.previous-master-keys",
					false
			);
		}

		return Map.of();
	}

	private static Map<String, byte[]> parsePreviousMasterKeys(
			String activeKeyId,
			String rawEntries,
			String propertyName,
			boolean allowLinesAndComments
	) {
		List<String> tokens = new ArrayList<>();
		if (allowLinesAndComments) {
			for (String rawLine : rawEntries.split("\\R")) {
				String trimmedLine = rawLine.trim();
				if (trimmedLine.isEmpty() || trimmedLine.startsWith("#")) {
					continue;
				}
				for (String part : trimmedLine.split(",", -1)) {
					tokens.add(part.trim());
				}
			}
		}
		else {
			for (String part : rawEntries.split(",", -1)) {
				tokens.add(part.trim());
			}
		}

		Map<String, byte[]> previous = new LinkedHashMap<>();
		for (String token : tokens) {
			if (token.isEmpty()) {
				throw new IllegalStateException(
						"Invalid empty entry in '" + propertyName + "': expected comma-separated '<keyId>:<base64Key>' pairs");
			}
			int sep = token.indexOf(':');
			if (sep <= 0 || sep >= token.length() - 1) {
				throw new IllegalStateException(
						"Invalid entry in '" + propertyName + "': expected '<keyId>:<base64Key>' format");
			}
			String keyId = validateKeyId(token.substring(0, sep), propertyName);
			if (keyId.equals(activeKeyId)) {
				throw new IllegalStateException(
						"Duplicate master key ID '" + keyId + "' in '" + propertyName + "' collides with active key ID");
			}
			if (previous.containsKey(keyId)) {
				throw new IllegalStateException(
						"Duplicate master key ID '" + keyId + "' in '" + propertyName + "'");
			}
			String base64Key = token.substring(sep + 1).trim();
			byte[] decoded = decodeAndValidateMasterKey(base64Key, propertyName + "[" + keyId + "]");
			previous.put(keyId, decoded);
		}
		return previous;
	}

	private static byte[] decodeAndValidateMasterKey(String base64Value, String propertyName) {
		byte[] decoded;
		try {
			decoded = Base64.getDecoder().decode(base64Value.trim());
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalStateException("Property '" + propertyName + "' must be valid Base64", ex);
		}
		if (decoded.length != MASTER_KEY_LENGTH_BYTES) {
			throw new IllegalStateException(
					"Property '" + propertyName + "' must decode to exactly "
							+ MASTER_KEY_LENGTH_BYTES + " bytes (256 bits), got " + decoded.length + " bytes");
		}
		return decoded;
	}

	private record ResolvedKeyring(
			String activeKeyId,
			SecretKey activeKey,
			Map<String, SecretKey> keyringById,
			List<SecretKey> orderedKeys
	) {
	}

}
