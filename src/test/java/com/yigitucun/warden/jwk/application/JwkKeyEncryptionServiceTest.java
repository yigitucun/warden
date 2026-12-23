package com.yigitucun.warden.jwk.application;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwkKeyEncryptionServiceTest {

	@Test
	void encryptsAndDecryptsRoundTripWithUniqueIvPerCall() {
		byte[] masterKey = randomBytes(32);
		KeyEncryptionService service = new KeyEncryptionService(masterKey);
		String secretJwk = "{\"kty\":\"RSA\",\"kid\":\"key-1\",\"d\":\"super-secret-private-exponent\"}";

		String encrypted1 = service.encrypt(secretJwk);
		String encrypted2 = service.encrypt(secretJwk);

		assertThat(encrypted1).startsWith("v1:");
		assertThat(encrypted1).doesNotContain("super-secret-private-exponent");
		assertThat(encrypted1).isNotEqualTo(encrypted2);
		assertThat(service.decrypt(encrypted1)).isEqualTo(secretJwk);
		assertThat(service.decrypt(encrypted2)).isEqualTo(secretJwk);
	}

	@Test
	void failsDecryptionWhenCiphertextIsTamperedOrMasterKeyDiffers() {
		KeyEncryptionService serviceA = new KeyEncryptionService(randomBytes(32));
		KeyEncryptionService serviceB = new KeyEncryptionService(randomBytes(32));
		String encrypted = serviceA.encrypt("{\"kty\":\"RSA\",\"d\":\"private\"}");

		assertThatThrownBy(() -> serviceB.decrypt(encrypted))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");

		byte[] decoded = Base64.getDecoder().decode(encrypted.substring("v1:".length()));
		decoded[decoded.length - 1] ^= 0x01;
		String tampered = "v1:" + Base64.getEncoder().encodeToString(decoded);

		assertThatThrownBy(() -> serviceA.decrypt(tampered))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");
	}

	@Test
	void rejectsInvalidInputsAndUnsupportedCiphertextFormats() {
		KeyEncryptionService service = new KeyEncryptionService(randomBytes(32));

		assertThatThrownBy(() -> service.encrypt(null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.encrypt("   ")).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.decrypt(null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.decrypt("   ")).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> service.decrypt("plain-unversioned"))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Unsupported");
		assertThatThrownBy(() -> service.decrypt("v1:not-valid-base64!!!"))
				.isInstanceOf(IllegalStateException.class);
		assertThatThrownBy(() -> service.decrypt("v1:" + Base64.getEncoder().encodeToString(new byte[16])))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("truncated");
	}

	@Test
	void acceptsValidConfiguredMasterKeyInAnyProfile() {
		String configuredKey = Base64.getEncoder().encodeToString(randomBytes(32));
		MockEnvironment prodEnv = new MockEnvironment();

		KeyEncryptionService service = new KeyEncryptionService(configuredKey, prodEnv);
		String encrypted = service.encrypt("{\"secret\":true}");

		assertThat(service.decrypt(encrypted)).isEqualTo("{\"secret\":true}");
	}

	@Test
	void generatesEphemeralKeyInDevAndTestProfilesWhenMasterKeyMissing() {
		MockEnvironment devEnv = new MockEnvironment();
		devEnv.setActiveProfiles("dev");
		KeyEncryptionService devService = new KeyEncryptionService("", devEnv);
		assertThat(devService.decrypt(devService.encrypt("dev-secret"))).isEqualTo("dev-secret");

		MockEnvironment testEnv = new MockEnvironment();
		testEnv.setActiveProfiles("test");
		KeyEncryptionService testService = new KeyEncryptionService(null, testEnv);
		assertThat(testService.decrypt(testService.encrypt("test-secret"))).isEqualTo("test-secret");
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

	@Test
	void loadsMasterKeyFromSecretFileAndTrimsWhitespace(@TempDir Path tempDir) throws Exception {
		byte[] rawKey = randomBytes(32);
		String base64Key = Base64.getEncoder().encodeToString(rawKey);
		Path secretFile = tempDir.resolve("master.key");
		Files.writeString(secretFile, "  " + base64Key + "\n");

		MockEnvironment prodEnv = new MockEnvironment();
		KeyEncryptionService fromFile = new KeyEncryptionService("", secretFile.toString(), prodEnv);
		KeyEncryptionService fromInline = new KeyEncryptionService(base64Key, "", prodEnv);

		String encrypted = fromFile.encrypt("{\"kty\":\"RSA\",\"d\":\"file-key-secret\"}");
		assertThat(fromInline.decrypt(encrypted)).isEqualTo("{\"kty\":\"RSA\",\"d\":\"file-key-secret\"}");
	}

	@Test
	void rejectsMasterKeyFileMisconfigurations(@TempDir Path tempDir) throws Exception {
		MockEnvironment prodEnv = new MockEnvironment();
		String validKey = Base64.getEncoder().encodeToString(randomBytes(32));
		Path validFile = tempDir.resolve("valid.key");
		Files.writeString(validFile, validKey);

		// Reject configuring both inline key and file simultaneously
		assertThatThrownBy(() -> new KeyEncryptionService(validKey, validFile.toString(), prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("not both");

		// Reject missing file
		Path missingFile = tempDir.resolve("missing.key");
		assertThatThrownBy(() -> new KeyEncryptionService("", missingFile.toString(), prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to read");

		// Reject blank file
		Path emptyFile = tempDir.resolve("empty.key");
		Files.writeString(emptyFile, "   \n");
		assertThatThrownBy(() -> new KeyEncryptionService("", emptyFile.toString(), prodEnv))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("must not be empty");

		// Reject invalid Base64 inside file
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
