package com.yigitucun.warden.credential.application;

import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Validates imported password hashes strictly against allowed algorithms and anti-DoS parameter bounds.
 *
 * <p>Supported formats:
 * <ul>
 *   <li>Argon2id (PHC): {@code $argon2id$v=19$m=<mem>,t=<iter>,p=<par>$<salt_b64>$<hash_b64>}</li>
 *   <li>BCrypt: {@code $2a$}, {@code $2b$}, {@code $2y$} with cost factor in {@code 4..14}</li>
 *   <li>PBKDF2-HMAC-SHA256: {@code $pbkdf2-sha256$<iterations>$<salt_b64>$<hash_b64>}</li>
 *   <li>PBKDF2-HMAC-SHA512: {@code $pbkdf2-sha512$<iterations>$<salt_b64>$<hash_b64>}</li>
 * </ul>
 *
 * <p>Validation errors never echo the raw hash value.
 */
public final class ImportedPasswordHashValidator {

	public static final int MAX_HASH_LENGTH = 512;

	public static final int MIN_ARGON2_MEMORY_KB = 1_024;
	public static final int MAX_ARGON2_MEMORY_KB = 65_536;
	public static final int MIN_ARGON2_ITERATIONS = 1;
	public static final int MAX_ARGON2_ITERATIONS = 10;
	public static final int MIN_ARGON2_PARALLELISM = 1;
	public static final int MAX_ARGON2_PARALLELISM = 8;
	public static final int MIN_ARGON2_SALT_BYTES = 8;
	public static final int MAX_ARGON2_SALT_BYTES = 64;
	public static final int MIN_ARGON2_HASH_BYTES = 16;
	public static final int MAX_ARGON2_HASH_BYTES = 64;

	// Matches Spring Security Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8().
	public static final int NATIVE_ARGON2_MEMORY_KB = 16_384;
	public static final int NATIVE_ARGON2_ITERATIONS = 2;
	public static final int NATIVE_ARGON2_PARALLELISM = 1;

	public static final int MIN_BCRYPT_COST = 4;
	public static final int MAX_BCRYPT_COST = 14;

	public static final int MIN_PBKDF2_ITERATIONS = 10_000;
	public static final int MAX_PBKDF2_ITERATIONS = 1_000_000;
	public static final int MIN_PBKDF2_SALT_BYTES = 8;
	public static final int MAX_PBKDF2_SALT_BYTES = 64;
	public static final int MIN_PBKDF2_SHA256_HASH_BYTES = 16;
	public static final int MAX_PBKDF2_SHA256_HASH_BYTES = 64;
	public static final int MIN_PBKDF2_SHA512_HASH_BYTES = 16;
	public static final int MAX_PBKDF2_SHA512_HASH_BYTES = 128;

	private static final Pattern ARGON2ID_PATTERN = Pattern.compile(
			"^\\$argon2id\\$v=19\\$m=(\\d{1,7}),t=(\\d{1,3}),p=(\\d{1,2})\\$([A-Za-z0-9+/]+)\\$([A-Za-z0-9+/]+)$"
	);
	private static final Pattern BCRYPT_PATTERN = Pattern.compile(
			"^\\$2([aby])\\$(\\d{2})\\$[./A-Za-z0-9]{53}$"
	);
	private static final Pattern PBKDF2_PATTERN = Pattern.compile(
			"^\\$pbkdf2-(sha256|sha512)\\$(\\d{1,9})\\$([A-Za-z0-9+/]+=*)\\$([A-Za-z0-9+/]+=*)$"
	);

	private ImportedPasswordHashValidator() {
	}

	public enum Algorithm {
		ARGON2ID,
		BCRYPT,
		PBKDF2_SHA256,
		PBKDF2_SHA512
	}

	public record ParsedHash(
			Algorithm algorithm,
			int memoryKb,
			int iterations,
			int parallelism,
			byte[] salt,
			byte[] hash
	) {

		public boolean isWeakerThanNativeArgon2() {
			return switch (this.algorithm) {
				case BCRYPT, PBKDF2_SHA256, PBKDF2_SHA512 -> true;
				case ARGON2ID -> this.memoryKb < NATIVE_ARGON2_MEMORY_KB
						|| this.iterations < NATIVE_ARGON2_ITERATIONS
						|| this.parallelism < NATIVE_ARGON2_PARALLELISM;
			};
		}

		@Override
		public String toString() {
			return "ParsedHash[algorithm=" + this.algorithm + "]";
		}

	}

	/**
	 * Validates an imported hash string and throws {@link IllegalArgumentException} with a
	 * safe, non-sensitive message if invalid or unsupported.
	 */
	public static ParsedHash validate(String rawHash) {
		if (rawHash == null || rawHash.isBlank()) {
			throw new IllegalArgumentException("Password hash must not be blank");
		}
		if (rawHash.length() > MAX_HASH_LENGTH) {
			throw new IllegalArgumentException("Password hash exceeds maximum allowed length");
		}
		if (rawHash.startsWith("{")) {
			throw new IllegalArgumentException(
					"Unsupported password hash prefix; provide raw PHC $argon2id$, BCrypt $2a$/$2b$/$2y$, or $pbkdf2-sha256$/$pbkdf2-sha512$");
		}
		if (rawHash.startsWith("$argon2id$")) {
			return parseArgon2id(rawHash);
		}
		if (rawHash.startsWith("$2")) {
			return parseBcrypt(rawHash);
		}
		if (rawHash.startsWith("$pbkdf2-")) {
			return parsePbkdf2(rawHash);
		}
		throw new IllegalArgumentException(
				"Unsupported password hash format; allowed formats are $argon2id$, $2a$/$2b$/$2y$, $pbkdf2-sha256$, and $pbkdf2-sha512$");
	}

	/**
	 * Parses and validates without throwing, returning {@code null} for invalid hashes.
	 */
	public static ParsedHash parseOrNull(String rawHash) {
		if (rawHash == null || rawHash.isEmpty() || rawHash.length() > MAX_HASH_LENGTH) {
			return null;
		}
		try {
			return validate(rawHash);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	private static ParsedHash parseArgon2id(String rawHash) {
		Matcher matcher = ARGON2ID_PATTERN.matcher(rawHash);
		if (!matcher.matches()) {
			throw new IllegalArgumentException("Invalid Argon2id PHC password hash format");
		}
		int memoryKb = parsePositiveInt(matcher.group(1), "Argon2id memory parameter");
		int iterations = parsePositiveInt(matcher.group(2), "Argon2id iterations parameter");
		int parallelism = parsePositiveInt(matcher.group(3), "Argon2id parallelism parameter");
		if (memoryKb < MIN_ARGON2_MEMORY_KB || memoryKb > MAX_ARGON2_MEMORY_KB) {
			throw new IllegalArgumentException(
					"Argon2id memory parameter must be between " + MIN_ARGON2_MEMORY_KB + " and " + MAX_ARGON2_MEMORY_KB + " KiB");
		}
		if (iterations < MIN_ARGON2_ITERATIONS || iterations > MAX_ARGON2_ITERATIONS) {
			throw new IllegalArgumentException(
					"Argon2id iterations parameter must be between " + MIN_ARGON2_ITERATIONS + " and " + MAX_ARGON2_ITERATIONS);
		}
		if (parallelism < MIN_ARGON2_PARALLELISM || parallelism > MAX_ARGON2_PARALLELISM) {
			throw new IllegalArgumentException(
					"Argon2id parallelism parameter must be between " + MIN_ARGON2_PARALLELISM + " and " + MAX_ARGON2_PARALLELISM);
		}
		byte[] salt = decodeBase64(matcher.group(4), "Argon2id salt");
		byte[] hash = decodeBase64(matcher.group(5), "Argon2id hash");
		if (salt.length < MIN_ARGON2_SALT_BYTES || salt.length > MAX_ARGON2_SALT_BYTES) {
			throw new IllegalArgumentException("Argon2id salt length is out of allowed bounds");
		}
		if (hash.length < MIN_ARGON2_HASH_BYTES || hash.length > MAX_ARGON2_HASH_BYTES) {
			throw new IllegalArgumentException("Argon2id hash length is out of allowed bounds");
		}
		return new ParsedHash(Algorithm.ARGON2ID, memoryKb, iterations, parallelism, salt, hash);
	}

	private static ParsedHash parseBcrypt(String rawHash) {
		Matcher matcher = BCRYPT_PATTERN.matcher(rawHash);
		if (!matcher.matches()) {
			throw new IllegalArgumentException("Invalid BCrypt password hash format; supported prefixes are $2a$, $2b$, $2y$");
		}
		int cost = parsePositiveInt(matcher.group(2), "BCrypt cost factor");
		if (cost < MIN_BCRYPT_COST || cost > MAX_BCRYPT_COST) {
			throw new IllegalArgumentException(
					"BCrypt cost factor must be between " + MIN_BCRYPT_COST + " and " + MAX_BCRYPT_COST);
		}
		return new ParsedHash(Algorithm.BCRYPT, 0, cost, 0, new byte[0], new byte[0]);
	}

	private static ParsedHash parsePbkdf2(String rawHash) {
		Matcher matcher = PBKDF2_PATTERN.matcher(rawHash);
		if (!matcher.matches()) {
			throw new IllegalArgumentException(
					"Invalid PBKDF2 password hash format; expected $pbkdf2-sha256$<iterations>$<salt>$<hash> or $pbkdf2-sha512$<iterations>$<salt>$<hash>");
		}
		String digest = matcher.group(1);
		Algorithm algorithm = "sha256".equals(digest) ? Algorithm.PBKDF2_SHA256 : Algorithm.PBKDF2_SHA512;
		int iterations = parsePositiveInt(matcher.group(2), "PBKDF2 iterations");
		if (iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS) {
			throw new IllegalArgumentException(
					"PBKDF2 iterations must be between " + MIN_PBKDF2_ITERATIONS + " and " + MAX_PBKDF2_ITERATIONS);
		}
		byte[] salt = decodeBase64(matcher.group(3), "PBKDF2 salt");
		byte[] hash = decodeBase64(matcher.group(4), "PBKDF2 hash");
		if (salt.length < MIN_PBKDF2_SALT_BYTES || salt.length > MAX_PBKDF2_SALT_BYTES) {
			throw new IllegalArgumentException("PBKDF2 salt length is out of allowed bounds");
		}
		int minHash = algorithm == Algorithm.PBKDF2_SHA256 ? MIN_PBKDF2_SHA256_HASH_BYTES : MIN_PBKDF2_SHA512_HASH_BYTES;
		int maxHash = algorithm == Algorithm.PBKDF2_SHA256 ? MAX_PBKDF2_SHA256_HASH_BYTES : MAX_PBKDF2_SHA512_HASH_BYTES;
		if (hash.length < minHash || hash.length > maxHash) {
			throw new IllegalArgumentException("PBKDF2 hash length is out of allowed bounds");
		}
		return new ParsedHash(algorithm, 0, iterations, 0, salt, hash);
	}

	private static int parsePositiveInt(String text, String label) {
		try {
			return Integer.parseInt(text);
		}
		catch (NumberFormatException ex) {
			throw new IllegalArgumentException(label + " is invalid", ex);
		}
	}

	private static byte[] decodeBase64(String encoded, String label) {
		try {
			return Base64.getDecoder().decode(encoded);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException(label + " is not valid Base64", ex);
		}
	}

}
