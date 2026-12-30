package com.yigitucun.warden.credential;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import com.yigitucun.warden.credential.application.ImportedPasswordHashValidator;
import com.yigitucun.warden.credential.application.ImportedPasswordHashValidator.Algorithm;
import com.yigitucun.warden.credential.application.ImportedPasswordHashValidator.ParsedHash;
import com.yigitucun.warden.credential.application.Sha256SecretPasswordEncoder;
import com.yigitucun.warden.credential.infrastructure.Argon2Bulkhead;
import com.yigitucun.warden.credential.infrastructure.PasswordEncoderConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ImportedPasswordHashTest {

	private static final String PASSWORD = "Correct-Horse-Battery-99!";

	private final PasswordEncoder passwordEncoder = createWardenPasswordEncoder();

	private static PasswordEncoder createWardenPasswordEncoder() {
		try {
			var method = PasswordEncoderConfiguration.class.getDeclaredMethod("passwordEncoder", Argon2Bulkhead.class);
			method.setAccessible(true);
			return (PasswordEncoder) method.invoke(
					new PasswordEncoderConfiguration(),
					new Argon2Bulkhead(2, 2_000L)
			);
		}
		catch (ReflectiveOperationException ex) {
			throw new AssertionError("Failed to create Warden PasswordEncoder", ex);
		}
	}

	@Test
	void acceptsValidArgon2idBcryptAndPbkdf2Hashes() throws Exception {
		String nativePhc = new Argon2PasswordEncoder(16, 32, 1, 16_384, 2).encode(PASSWORD);
		ParsedHash parsedArgon2 = ImportedPasswordHashValidator.validate(nativePhc);
		assertThat(parsedArgon2.algorithm()).isEqualTo(Algorithm.ARGON2ID);
		assertThat(parsedArgon2.isWeakerThanNativeArgon2()).isFalse();
		assertThat(this.passwordEncoder.matches(PASSWORD, nativePhc)).isTrue();
		assertThat(this.passwordEncoder.matches("wrong", nativePhc)).isFalse();
		assertThat(this.passwordEncoder.upgradeEncoding(nativePhc)).isFalse();

		String weakArgon2 = new Argon2PasswordEncoder(16, 32, 1, 4_096, 1).encode(PASSWORD);
		ParsedHash parsedWeak = ImportedPasswordHashValidator.validate(weakArgon2);
		assertThat(parsedWeak.algorithm()).isEqualTo(Algorithm.ARGON2ID);
		assertThat(parsedWeak.isWeakerThanNativeArgon2()).isTrue();
		assertThat(this.passwordEncoder.matches(PASSWORD, weakArgon2)).isTrue();
		assertThat(this.passwordEncoder.upgradeEncoding(weakArgon2)).isTrue();

		String bcrypt2a = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(4));
		String bcrypt2b = "$2b$" + bcrypt2a.substring(4);
		String bcrypt2y = "$2y$" + bcrypt2a.substring(4);
		for (String hash : new String[] { bcrypt2a, bcrypt2b, bcrypt2y }) {
			ParsedHash parsed = ImportedPasswordHashValidator.validate(hash);
			assertThat(parsed.algorithm()).isEqualTo(Algorithm.BCRYPT);
			assertThat(parsed.isWeakerThanNativeArgon2()).isTrue();
			assertThat(this.passwordEncoder.matches(PASSWORD, hash)).isTrue();
			assertThat(this.passwordEncoder.matches("wrong", hash)).isFalse();
			assertThat(this.passwordEncoder.upgradeEncoding(hash)).isTrue();
		}

		String pbkdf2Sha256 = encodePbkdf2("sha256", "PBKDF2WithHmacSHA256", PASSWORD, 10_000, 32);
		ParsedHash parsed256 = ImportedPasswordHashValidator.validate(pbkdf2Sha256);
		assertThat(parsed256.algorithm()).isEqualTo(Algorithm.PBKDF2_SHA256);
		assertThat(parsed256.isWeakerThanNativeArgon2()).isTrue();
		assertThat(this.passwordEncoder.matches(PASSWORD, pbkdf2Sha256)).isTrue();
		assertThat(this.passwordEncoder.matches("wrong", pbkdf2Sha256)).isFalse();
		assertThat(this.passwordEncoder.upgradeEncoding(pbkdf2Sha256)).isTrue();

		String pbkdf2Sha512 = encodePbkdf2("sha512", "PBKDF2WithHmacSHA512", PASSWORD, 10_000, 64);
		ParsedHash parsed512 = ImportedPasswordHashValidator.validate(pbkdf2Sha512);
		assertThat(parsed512.algorithm()).isEqualTo(Algorithm.PBKDF2_SHA512);
		assertThat(parsed512.isWeakerThanNativeArgon2()).isTrue();
		assertThat(this.passwordEncoder.matches(PASSWORD, pbkdf2Sha512)).isTrue();
		assertThat(this.passwordEncoder.matches("wrong", pbkdf2Sha512)).isFalse();
		assertThat(this.passwordEncoder.upgradeEncoding(pbkdf2Sha512)).isTrue();
	}

	@Test
	void neverTriggersUpgradeForNativePrefixedArgon2OrSha256ClientSecrets() {
		String encodedNative = this.passwordEncoder.encode(PASSWORD);
		assertThat(encodedNative).startsWith("{argon2}$argon2id$");
		assertThat(this.passwordEncoder.upgradeEncoding(encodedNative)).isFalse();

		String sha256Secret = Sha256SecretPasswordEncoder.encodePrefixed("high-entropy-secret-value-123456");
		assertThat(sha256Secret).startsWith(Sha256SecretPasswordEncoder.PREFIX);
		assertThat(this.passwordEncoder.upgradeEncoding(sha256Secret)).isFalse();
	}

	@Test
	void rejectsPlaintextNoopWeakAlgorithmsOutOfBoundsParamsAndMalformedHashesWithoutLeakingValue() throws Exception {
		String salt16 = Base64.getEncoder().encodeToString(new byte[16]);
		String hash32 = Base64.getEncoder().encodeToString(new byte[32]);
		String saltNoPad = Base64.getEncoder().withoutPadding().encodeToString(new byte[16]);
		String hashNoPad = Base64.getEncoder().withoutPadding().encodeToString(new byte[32]);

		String[] invalidHashes = {
				"plaintext-password-secret",
				"{noop}super-secret-value",
				"{MD5}d41d8cd98f00b204e9800998ecf8427e",
				"{SHA}5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
				"5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
				"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
				"$1$salt$hash",
				"$2a$03$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
				"$2a$15$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
				"$2b$16$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
				"$2y$31$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
				"$pbkdf2-sha256$9999$" + salt16 + "$" + hash32,
				"$pbkdf2-sha256$1000001$" + salt16 + "$" + hash32,
				"$pbkdf2-sha512$5000$" + salt16 + "$" + hash32,
				"$pbkdf2-sha512$2000000$" + salt16 + "$" + hash32,
				"$pbkdf2-sha1$20000$" + salt16 + "$" + hash32,
				"$argon2id$v=19$m=512,t=2,p=1$" + saltNoPad + "$" + hashNoPad,
				"$argon2id$v=19$m=131072,t=2,p=1$" + saltNoPad + "$" + hashNoPad,
				"$argon2id$v=19$m=16384,t=11,p=1$" + saltNoPad + "$" + hashNoPad,
				"$argon2id$v=19$m=16384,t=2,p=9$" + saltNoPad + "$" + hashNoPad,
				"$argon2i$v=19$m=16384,t=2,p=1$" + saltNoPad + "$" + hashNoPad,
				"$argon2id$v=19$malformed"
		};

		for (String invalid : invalidHashes) {
			assertThatThrownBy(() -> ImportedPasswordHashValidator.validate(invalid))
					.as("Expected rejection for invalid hash")
					.isInstanceOf(IllegalArgumentException.class)
					.satisfies(ex -> assertThat(ex.getMessage()).doesNotContain(invalid));
			assertThat(this.passwordEncoder.matches(PASSWORD, invalid)).isFalse();
			assertThat(this.passwordEncoder.upgradeEncoding(invalid)).isFalse();
		}
	}

	@Test
	void bulkheadPermitsAreAlwaysReleasedDuringArgon2MatchAndEncode() {
		Argon2Bulkhead bulkhead = new Argon2Bulkhead(1, 2_000L);
		AtomicInteger calls = new AtomicInteger();
		PasswordEncoder encoder = createEncoderWithBulkhead(bulkhead);
		String weakArgon2 = new Argon2PasswordEncoder(16, 32, 1, 4_096, 1).encode(PASSWORD);
		assertThat(encoder.matches(PASSWORD, weakArgon2)).isTrue();
		assertThat(bulkhead.availablePermits()).isEqualTo(1);
		String upgraded = encoder.encode(PASSWORD);
		assertThat(upgraded).startsWith("{argon2}$argon2id$");
		assertThat(bulkhead.availablePermits()).isEqualTo(1);
		calls.incrementAndGet();
		assertThat(calls.get()).isEqualTo(1);
	}

	private static PasswordEncoder createEncoderWithBulkhead(Argon2Bulkhead bulkhead) {
		try {
			var method = PasswordEncoderConfiguration.class.getDeclaredMethod("passwordEncoder", Argon2Bulkhead.class);
			method.setAccessible(true);
			return (PasswordEncoder) method.invoke(new PasswordEncoderConfiguration(), bulkhead);
		}
		catch (ReflectiveOperationException ex) {
			throw new AssertionError(ex);
		}
	}

	static String encodePbkdf2(String label, String jcaAlg, String password, int iterations, int hashBytes)
			throws Exception {
		byte[] salt = new byte[16];
		new SecureRandom().nextBytes(salt);
		PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, hashBytes * 8);
		byte[] derived;
		try {
			derived = SecretKeyFactory.getInstance(jcaAlg).generateSecret(spec).getEncoded();
		}
		finally {
			spec.clearPassword();
		}
		String saltB64 = Base64.getEncoder().encodeToString(salt);
		String hashB64 = Base64.getEncoder().encodeToString(derived);
		return "$pbkdf2-" + label + "$" + iterations + "$" + saltB64 + "$" + hashB64;
	}

}
