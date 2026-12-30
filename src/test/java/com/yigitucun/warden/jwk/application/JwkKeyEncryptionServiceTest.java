package com.yigitucun.warden.jwk.application;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwkKeyEncryptionServiceTest {

	private static final UUID REALM_A = UUID.fromString("11111111-1111-1111-1111-111111111111");
	private static final UUID REALM_B = UUID.fromString("22222222-2222-2222-2222-222222222222");
	private static final UUID ENTITY_1 = UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
	private static final UUID ENTITY_2 = UUID.fromString("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");

	@Test
	void encryptsAndDecryptsV2RoundTripWithUniqueIvPerCallAndCanonicalAad() {
		byte[] masterKey = randomBytes(32);
		KeyEncryptionService service = new KeyEncryptionService(masterKey);
		EncryptionContext ctx = EncryptionContext.jwkPrivateKey(REALM_A);
		String secretJwk = "{\"kty\":\"RSA\",\"kid\":\"key-1\",\"d\":\"super-secret-private-exponent\"}";

		assertThat(ctx.canonicalAad()).isEqualTo("warden:v2|jwk.private_key|" + REALM_A);
		assertThat(EncryptionContext.totpSecret(REALM_A, ENTITY_1).canonicalAad())
				.isEqualTo("warden:v2|mfa.totp_secret|" + REALM_A + "|" + ENTITY_1);

		String encrypted1 = service.encrypt(secretJwk, ctx);
		String encrypted2 = service.encrypt(secretJwk, ctx);

		assertThat(encrypted1).startsWith("v2:k1:");
		assertThat(encrypted1).doesNotContain("super-secret-private-exponent");
		assertThat(encrypted1).isNotEqualTo(encrypted2);
		assertThat(service.isEncrypted(encrypted1)).isTrue();
		assertThat(service.needsReencryption(encrypted1)).isFalse();
		assertThat(service.decrypt(encrypted1, ctx)).isEqualTo(secretJwk);
		assertThat(service.decrypt(encrypted2, ctx)).isEqualTo(secretJwk);
	}

	@Test
	void rejectsCrossTenantCrossPurposeAndCrossEntityAadTransplant() {
		KeyEncryptionService service = new KeyEncryptionService(randomBytes(32));
		EncryptionContext realmAJwk = EncryptionContext.jwkPrivateKey(REALM_A);
		String ciphertext = service.encrypt("top-secret-jwk", realmAJwk);

		// Different realm
		assertThatThrownBy(() -> service.decrypt(ciphertext, EncryptionContext.jwkPrivateKey(REALM_B)))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");

		// Different purpose in same realm
		assertThatThrownBy(() -> service.decrypt(ciphertext, EncryptionContext.smtpPassword(REALM_A)))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");

		// Entity-scoped ciphertext transplanted to different entity in same realm
		EncryptionContext user1Totp = EncryptionContext.totpSecret(REALM_A, ENTITY_1);
		String totpCiphertext = service.encrypt("JBSWY3DPEHPK3PXP", user1Totp);
		assertThat(service.decrypt(totpCiphertext, user1Totp)).isEqualTo("JBSWY3DPEHPK3PXP");

		assertThatThrownBy(() -> service.decrypt(totpCiphertext, EncryptionContext.totpSecret(REALM_A, ENTITY_2)))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");

		assertThatThrownBy(() -> service.decrypt(totpCiphertext, EncryptionContext.of(REALM_A, EncryptionContext.PURPOSE_TOTP_SECRET)))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");
	}

	@Test
	void failsDecryptionWhenV2CiphertextIsTamperedOrMasterKeyDiffers() {
		KeyEncryptionService serviceA = new KeyEncryptionService(randomBytes(32));
		KeyEncryptionService serviceB = new KeyEncryptionService(randomBytes(32));
		EncryptionContext ctx = EncryptionContext.jwkPrivateKey(REALM_A);
		String encrypted = serviceA.encrypt("{\"kty\":\"RSA\",\"d\":\"private\"}", ctx);

		assertThatThrownBy(() -> serviceB.decrypt(encrypted, ctx))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");

		byte[] decoded = Base64.getDecoder().decode(encrypted.substring("v2:k1:".length()));
		decoded[decoded.length - 1] ^= 0x01;
		String tampered = "v2:k1:" + Base64.getEncoder().encodeToString(decoded);

		assertThatThrownBy(() -> serviceA.decrypt(tampered, ctx))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");
	}

	@Test
	void decryptsLegacyV1CiphertextsWithActiveOrPreviousKeysAndFlagsReencryption() {
		byte[] key1 = randomBytes(32);
		byte[] key2 = randomBytes(32);
		EncryptionContext ctx = EncryptionContext.smtpPassword(REALM_A);

		KeyEncryptionService k1Only = KeyEncryptionService.fromKeyring("k1", key1, Map.of());
		String legacyV1 = k1Only.encryptLegacyV1ForTest("legacy-smtp-password");

		assertThat(legacyV1).startsWith("v1:");
		assertThat(k1Only.isEncrypted(legacyV1)).isTrue();
		assertThat(k1Only.needsReencryption(legacyV1)).isTrue();
		assertThat(k1Only.decrypt(legacyV1, ctx)).isEqualTo("legacy-smtp-password");

		// After rotating active to k2 with k1 as previous key, legacy v1 still decrypts
		KeyEncryptionService rotated = KeyEncryptionService.fromKeyring("k2", key2, Map.of("k1", key1));
		assertThat(rotated.isEncrypted(legacyV1)).isTrue();
		assertThat(rotated.needsReencryption(legacyV1)).isTrue();
		assertThat(rotated.decrypt(legacyV1, ctx)).isEqualTo("legacy-smtp-password");

		// After dropping k1, legacy v1 fails cleanly
		KeyEncryptionService k2Only = KeyEncryptionService.fromKeyring("k2", key2, Map.of());
		assertThatThrownBy(() -> k2Only.decrypt(legacyV1, ctx))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");
	}

	@Test
	void supportsFullMultiKeyRotationLifecycleAndRejectsUnknownKeyIdWithoutFallback() {
		byte[] key1 = randomBytes(32);
		byte[] key2 = randomBytes(32);
		EncryptionContext ctx = EncryptionContext.idpClientSecret(REALM_A, ENTITY_1);

		// 1. Encrypt under k1
		KeyEncryptionService phase1 = KeyEncryptionService.fromKeyring("k1", key1, Map.of());
		String cipherK1 = phase1.encrypt("client-secret-value", ctx);
		assertThat(cipherK1).startsWith("v2:k1:");
		assertThat(phase1.needsReencryption(cipherK1)).isFalse();

		// 2. Rotate active to k2 while keeping k1 in previous
		KeyEncryptionService phase2 = KeyEncryptionService.fromKeyring("k2", key2, Map.of("k1", key1));
		assertThat(phase2.isEncrypted(cipherK1)).isTrue();
		assertThat(phase2.needsReencryption(cipherK1)).isTrue();
		String plaintext = phase2.decrypt(cipherK1, ctx);
		assertThat(plaintext).isEqualTo("client-secret-value");

		// Wrong AAD under previous key MUST still fail (never falls back to AAD-less)
		assertThatThrownBy(() -> phase2.decrypt(cipherK1, EncryptionContext.idpClientSecret(REALM_B, ENTITY_1)))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");

		// 3. Re-encrypt under k2
		String cipherK2 = phase2.encrypt(plaintext, ctx);
		assertThat(cipherK2).startsWith("v2:k2:");
		assertThat(phase2.needsReencryption(cipherK2)).isFalse();

		// 4. Remove k1 completely -> k2 succeeds, k1 fails with unknown key ID (still recognized as encrypted!)
		KeyEncryptionService phase3 = KeyEncryptionService.fromKeyring("k2", key2, Map.of());
		assertThat(phase3.decrypt(cipherK2, ctx)).isEqualTo("client-secret-value");
		assertThat(phase3.isEncrypted(cipherK1)).isTrue();
		assertThat(phase3.needsReencryption(cipherK1)).isTrue();
		assertThatThrownBy(() -> phase3.decrypt(cipherK1, ctx))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Unknown master key ID 'k1'");
	}

	@Test
	void derivesActiveAndOrderedVerificationSubkeysAcrossKeyring() {
		byte[] key1 = randomBytes(32);
		byte[] key2 = randomBytes(32);
		byte[] key0 = randomBytes(32);

		Map<String, byte[]> previous = new LinkedHashMap<>();
		previous.put("k1", key1);
		previous.put("k0", key0);

		KeyEncryptionService k1Service = KeyEncryptionService.fromKeyring("k1", key1, Map.of());
		KeyEncryptionService k2Service = KeyEncryptionService.fromKeyring("k2", key2, previous);
		KeyEncryptionService k0Service = KeyEncryptionService.fromKeyring("k0", key0, Map.of());

		String purpose = "warden.bot.altcha.hmac.v1";
		byte[] activeK2 = k2Service.deriveActiveSubkey(purpose);
		List<byte[]> verificationKeys = k2Service.deriveVerificationSubkeys(purpose);

		assertThat(verificationKeys).hasSize(3);
		assertThat(verificationKeys.get(0)).isEqualTo(activeK2);
		assertThat(verificationKeys.get(1)).isEqualTo(k1Service.deriveActiveSubkey(purpose));
		assertThat(verificationKeys.get(2)).isEqualTo(k0Service.deriveActiveSubkey(purpose));
		assertThat(activeK2).isNotEqualTo(k1Service.deriveActiveSubkey(purpose));
	}

	@Test
	void rejectsInvalidInputsUnsupportedFormatsAndInvalidEncryptionContext() {
		KeyEncryptionService service = new KeyEncryptionService(randomBytes(32));
		EncryptionContext ctx = EncryptionContext.jwkPrivateKey(REALM_A);

		assertThat(service.isEncrypted(null)).isFalse();
		assertThat(service.isEncrypted("")).isFalse();
		assertThat(service.isEncrypted("plain-token")).isFalse();
		assertThat(service.isEncrypted("v1:")).isFalse();
		assertThat(service.isEncrypted("v2:k1:")).isFalse();
		assertThat(service.isEncrypted("v2::payload")).isFalse();
		assertThat(service.isEncrypted("v2:bad|id:payload")).isFalse();
		assertThat(service.needsReencryption(null)).isFalse();
		assertThat(service.needsReencryption("")).isFalse();
		assertThat(service.needsReencryption("plain-token")).isFalse();

		assertThatThrownBy(() -> service.encrypt(null, ctx)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.encrypt("   ", ctx)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.encrypt("secret", null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.decrypt(null, ctx)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.decrypt("   ", ctx)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.decrypt("v2:k1:abc", null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.decrypt("plain-unversioned", ctx))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Unsupported");
		assertThatThrownBy(() -> service.decrypt("v1:not-valid-base64!!!", ctx))
				.isInstanceOf(IllegalStateException.class);
		assertThatThrownBy(() -> service.decrypt("v1:" + Base64.getEncoder().encodeToString(new byte[16]), ctx))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("truncated");
		assertThatThrownBy(() -> service.decrypt("v2:k1:not-valid-base64!!!", ctx))
				.isInstanceOf(IllegalStateException.class);
		assertThatThrownBy(() -> service.decrypt("v2:k1:" + Base64.getEncoder().encodeToString(new byte[16]), ctx))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("truncated");
		assertThatThrownBy(() -> service.decrypt("v2:missing-second-colon", ctx))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Malformed v2");

		assertThatThrownBy(() -> EncryptionContext.of(null, "jwk.private_key"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> EncryptionContext.of(REALM_A, ""))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> EncryptionContext.of(REALM_A, "bad|purpose"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> EncryptionContext.of(REALM_A, "bad:purpose"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> EncryptionContext.of(REALM_A, "jwk.private_key", null))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void acceptsValidConfiguredMasterKeyAndPreviousKeysInAnyProfile() {
		String key1 = Base64.getEncoder().encodeToString(randomBytes(32));
		String key2 = Base64.getEncoder().encodeToString(randomBytes(32));
		MockEnvironment prodEnv = new MockEnvironment();
		EncryptionContext ctx = EncryptionContext.jwkPrivateKey(REALM_A);

		KeyEncryptionService serviceK1 = new KeyEncryptionService(key1, "", "k1", "", "", prodEnv);
		String encryptedWithK1 = serviceK1.encrypt("{\"secret\":true}", ctx);
		assertThat(encryptedWithK1).startsWith("v2:k1:");

		KeyEncryptionService serviceK2 = new KeyEncryptionService(key2, "", "k2", "k1:" + key1, "", prodEnv);
		assertThat(serviceK2.activeKeyId()).isEqualTo("k2");
		assertThat(serviceK2.keyringSize()).isEqualTo(2);
		assertThat(serviceK2.decrypt(encryptedWithK1, ctx)).isEqualTo("{\"secret\":true}");
		assertThat(serviceK2.encrypt("{\"secret\":true}", ctx)).startsWith("v2:k2:");
	}

	@Test
	void generatesEphemeralKeyInDevAndTestProfilesWhenMasterKeyMissing() {
		EncryptionContext ctx = EncryptionContext.jwkPrivateKey(REALM_A);

		MockEnvironment devEnv = new MockEnvironment();
		devEnv.setActiveProfiles("dev");
		KeyEncryptionService devService = new KeyEncryptionService("", devEnv);
		assertThat(devService.decrypt(devService.encrypt("dev-secret", ctx), ctx)).isEqualTo("dev-secret");

		MockEnvironment testEnv = new MockEnvironment();
		testEnv.setActiveProfiles("test");
		KeyEncryptionService testService = new KeyEncryptionService(null, testEnv);
		assertThat(testService.decrypt(testService.encrypt("test-secret", ctx), ctx)).isEqualTo("test-secret");
	}

	@Test
	void failsFastInProductionWhenMasterKeyIsMissingOrInvalid() {
		MockEnvironment prodEnv = new MockEnvironment();

		assertThatThrownBy(() -> new KeyEncryptionService("", prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("warden.security.master-key");

		assertThatThrownBy(() -> new KeyEncryptionService("not-base64!!!", prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("valid Base64");

		String shortKey = Base64.getEncoder().encodeToString(randomBytes(16));
		assertThatThrownBy(() -> new KeyEncryptionService(shortKey, prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("32 bytes");
	}

	@ParameterizedTest
	@ValueSource(strings = { "", "   ", "bad:id", "bad|id", "bad id", "bad.id", "012345678901234567890123456789012" })
	void failsFastOnInvalidActiveMasterKeyId(String badKeyId) {
		MockEnvironment prodEnv = new MockEnvironment();
		String validKey = Base64.getEncoder().encodeToString(randomBytes(32));

		assertThatThrownBy(() -> new KeyEncryptionService(validKey, "", badKeyId, "", "", prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("master-key-id");
	}

	@Test
	void failsFastOnDuplicateInvalidOrMalformedPreviousMasterKeys() {
		MockEnvironment prodEnv = new MockEnvironment();
		String validKey1 = Base64.getEncoder().encodeToString(randomBytes(32));
		String validKey2 = Base64.getEncoder().encodeToString(randomBytes(32));
		String shortKey = Base64.getEncoder().encodeToString(randomBytes(16));

		// Collision with active key ID
		assertThatThrownBy(() -> new KeyEncryptionService(validKey2, "", "k2", "k2:" + validKey1, "", prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("collides with active key ID");

		// Duplicate key ID within previous keys
		assertThatThrownBy(() -> new KeyEncryptionService(
				validKey2, "", "k2", "k1:" + validKey1 + ",k1:" + validKey2, "", prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Duplicate master key ID 'k1'");

		// Invalid key ID in previous keys
		assertThatThrownBy(() -> new KeyEncryptionService(validKey2, "", "k2", "bad|kid:" + validKey1, "", prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("previous-master-keys");

		// Invalid length in previous keys
		assertThatThrownBy(() -> new KeyEncryptionService(validKey2, "", "k2", "k1:" + shortKey, "", prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("32 bytes");

		// Missing colon
		assertThatThrownBy(() -> new KeyEncryptionService(validKey2, "", "k2", validKey1, "", prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("<keyId>:<base64Key>");

		// Empty trailing entry
		assertThatThrownBy(() -> new KeyEncryptionService(validKey2, "", "k2", "k1:" + validKey1 + ",", "", prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Invalid empty entry");
	}

	@Test
	void loadsActiveAndPreviousMasterKeysFromSecretFilesAndRejectsMisconfigurations(@TempDir Path tempDir) throws Exception {
		byte[] rawKey1 = randomBytes(32);
		byte[] rawKey2 = randomBytes(32);
		String base64Key1 = Base64.getEncoder().encodeToString(rawKey1);
		String base64Key2 = Base64.getEncoder().encodeToString(rawKey2);
		Path activeSecretFile = tempDir.resolve("master.key");
		Files.writeString(activeSecretFile, "  " + base64Key2 + "\n");

		Path previousKeysFile = tempDir.resolve("previous.keys");
		Files.writeString(previousKeysFile, "# rotated keys\n\nk1:" + base64Key1 + "\n");

		MockEnvironment prodEnv = new MockEnvironment();
		EncryptionContext ctx = EncryptionContext.jwkPrivateKey(REALM_A);

		KeyEncryptionService k1Service = new KeyEncryptionService(base64Key1, "", "k1", "", "", prodEnv);
		String cipherFromK1 = k1Service.encrypt("{\"kty\":\"RSA\",\"d\":\"file-key-secret\"}", ctx);

		KeyEncryptionService fromFiles = new KeyEncryptionService(
				"", activeSecretFile.toString(), "k2", "", previousKeysFile.toString(), prodEnv);
		assertThat(fromFiles.decrypt(cipherFromK1, ctx)).isEqualTo("{\"kty\":\"RSA\",\"d\":\"file-key-secret\"}");

		// Blank previous keys file is treated as no previous keys
		Path blankPrevFile = tempDir.resolve("blank-prev.keys");
		Files.writeString(blankPrevFile, "  \n");
		KeyEncryptionService withBlankPrev = new KeyEncryptionService(
				base64Key2, "", "k2", "", blankPrevFile.toString(), prodEnv);
		assertThat(withBlankPrev.keyringSize()).isEqualTo(1);

		// Reject configuring both inline and file for active key
		assertThatThrownBy(() -> new KeyEncryptionService(base64Key2, activeSecretFile.toString(), prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("not both");

		// Reject configuring both inline and file for previous keys
		assertThatThrownBy(() -> new KeyEncryptionService(
				base64Key2, "", "k2", "k1:" + base64Key1, previousKeysFile.toString(), prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("not both");

		// Reject missing active key file
		Path missingFile = tempDir.resolve("missing.key");
		assertThatThrownBy(() -> new KeyEncryptionService("", missingFile.toString(), prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to read");

		// Reject missing previous keys file
		assertThatThrownBy(() -> new KeyEncryptionService(
				base64Key2, "", "k2", "", missingFile.toString(), prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("previous-master-keys-file");

		// Reject blank active key file
		Path emptyFile = tempDir.resolve("empty.key");
		Files.writeString(emptyFile, "   \n");
		assertThatThrownBy(() -> new KeyEncryptionService("", emptyFile.toString(), prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("must not be empty");

		// Reject invalid Base64 inside active key file
		Path invalidFile = tempDir.resolve("invalid.key");
		Files.writeString(invalidFile, "not-valid-base64!!!");
		assertThatThrownBy(() -> new KeyEncryptionService("", invalidFile.toString(), prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("warden.security.master-key-file");
	}

	private static byte[] randomBytes(int length) {
		byte[] bytes = new byte[length];
		new SecureRandom().nextBytes(bytes);
		return bytes;
	}

}
