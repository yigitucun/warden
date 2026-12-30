package com.yigitucun.warden.credential.infrastructure;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import com.yigitucun.warden.credential.application.ImportedPasswordHashValidator;
import com.yigitucun.warden.credential.application.ImportedPasswordHashValidator.ParsedHash;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Verification-only fallback encoder for unprefixed hashes:
 * <ul>
 *   <li>Legacy/imported PHC {@code $argon2id$} (bounded parameters, delegated through {@link Argon2Bulkhead})</li>
 *   <li>Imported BCrypt ({@code $2a$}, {@code $2b$}, {@code $2y$}, cost {@code 4..14})</li>
 *   <li>Imported PBKDF2-HMAC-SHA256 / PBKDF2-HMAC-SHA512 (iterations {@code 10_000..1_000_000})</li>
 * </ul>
 *
 * <p>Rejects malformed hashes and out-of-bounds parameters without throwing or leaking hash details.
 */
final class ImportedPasswordHashFallbackEncoder implements PasswordEncoder {

	private static final int MAX_VERIFY_PASSWORD_LENGTH = 1_024;

	private final PasswordEncoder argon2Encoder;

	ImportedPasswordHashFallbackEncoder(PasswordEncoder argon2Encoder) {
		this.argon2Encoder = Objects.requireNonNull(argon2Encoder, "argon2Encoder must not be null");
	}

	@Override
	public String encode(CharSequence rawPassword) {
		throw new UnsupportedOperationException("ImportedPasswordHashFallbackEncoder is verification-only");
	}

	@Override
	public boolean matches(CharSequence rawPassword, String encodedPassword) {
		if (rawPassword == null || rawPassword.isEmpty() || rawPassword.length() > MAX_VERIFY_PASSWORD_LENGTH) {
			return false;
		}
		ParsedHash parsed = ImportedPasswordHashValidator.parseOrNull(encodedPassword);
		if (parsed == null) {
			return false;
		}
		return switch (parsed.algorithm()) {
			case ARGON2ID -> this.argon2Encoder.matches(rawPassword, encodedPassword);
			case BCRYPT -> matchesBcrypt(rawPassword, encodedPassword);
			case PBKDF2_SHA256 -> matchesPbkdf2Sha256(rawPassword, parsed);
			case PBKDF2_SHA512 -> matchesPbkdf2Sha512(rawPassword, parsed);
		};
	}

	@Override
	public boolean upgradeEncoding(String encodedPassword) {
		ParsedHash parsed = ImportedPasswordHashValidator.parseOrNull(encodedPassword);
		if (parsed == null) {
			return false;
		}
		return parsed.isWeakerThanNativeArgon2();
	}

	private static boolean matchesBcrypt(CharSequence rawPassword, String encodedPassword) {
		try {
			return BCrypt.checkpw(rawPassword.toString(), encodedPassword);
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
	}

	private static boolean matchesPbkdf2Sha256(CharSequence rawPassword, ParsedHash parsed) {
		try {
			// Literal algorithm name ensures GraalVM Native Image registers the SunJCE provider statically.
			return matchesPbkdf2(rawPassword, parsed, SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"));
		}
		catch (GeneralSecurityException ex) {
			return false;
		}
	}

	private static boolean matchesPbkdf2Sha512(CharSequence rawPassword, ParsedHash parsed) {
		try {
			// Literal algorithm name ensures GraalVM Native Image registers the SunJCE provider statically.
			return matchesPbkdf2(rawPassword, parsed, SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512"));
		}
		catch (GeneralSecurityException ex) {
			return false;
		}
	}

	private static boolean matchesPbkdf2(CharSequence rawPassword, ParsedHash parsed, SecretKeyFactory factory) {
		char[] passwordChars = new char[rawPassword.length()];
		for (int i = 0; i < rawPassword.length(); i++) {
			passwordChars[i] = rawPassword.charAt(i);
		}
		PBEKeySpec spec = new PBEKeySpec(passwordChars, parsed.salt(), parsed.iterations(), parsed.hash().length * 8);
		byte[] derived = null;
		try {
			derived = factory.generateSecret(spec).getEncoded();
			return MessageDigest.isEqual(parsed.hash(), derived);
		}
		catch (GeneralSecurityException | IllegalArgumentException ex) {
			return false;
		}
		finally {
			spec.clearPassword();
			Arrays.fill(passwordChars, '\0');
			if (derived != null) {
				Arrays.fill(derived, (byte) 0);
			}
		}
	}

}
