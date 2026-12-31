package com.yigitucun.warden.attackprotection.application;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.infrastructure.AltchaReplayRepository;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Self-hosted, zero-external-call Proof-of-Work bot detection compatible with ALTCHA's
 * SHA-256 HMAC challenge protocol.
 *
 * <p>Uses a domain-separated HMAC-SHA-256 key derived from {@link KeyEncryptionService}
 * and PostgreSQL-backed {@link AltchaReplayRepository} ({@code altcha_consumed_challenges})
 * for multi-node and restart-safe replay protection.
 */
@Service
public class AltchaService implements BotDetectionProviderVerifier {

	public static final String ALGORITHM = "SHA-256";
	public static final int MAX_PAYLOAD_LENGTH = 4_096;
	private static final String SUBKEY_PURPOSE = "warden.bot.altcha.hmac.v1";
	private static final int SALT_RANDOM_BYTES = 12;
	private static final long REPLAY_CACHE_MAX_SIZE = 50_000;
	private static final Duration REPLAY_CACHE_TTL = Duration.ofMinutes(35);
	private static final HexFormat HEX = HexFormat.of();

	private final List<byte[]> verificationHmacKeys;
	private final @Nullable AltchaReplayRepository replayRepository;
	private final Clock clock;
	private final SecureRandom secureRandom;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();
	// In-memory fallback used ONLY by pure unit tests constructed without a database repository.
	private final @Nullable Cache<String, Boolean> localUnitTestReplayCache;

	@Autowired
	public AltchaService(KeyEncryptionService keyEncryptionService, AltchaReplayRepository replayRepository) {
		this(
				keyEncryptionService.deriveVerificationSubkeys(SUBKEY_PURPOSE),
				Objects.requireNonNull(replayRepository, "replayRepository must not be null"),
				Clock.systemUTC(),
				new SecureRandom()
		);
	}

	AltchaService(
			KeyEncryptionService keyEncryptionService,
			@Nullable AltchaReplayRepository replayRepository,
			Clock clock,
			SecureRandom secureRandom
	) {
		this(keyEncryptionService.deriveVerificationSubkeys(SUBKEY_PURPOSE), replayRepository, clock, secureRandom);
	}

	AltchaService(KeyEncryptionService keyEncryptionService, Clock clock, SecureRandom secureRandom) {
		this(keyEncryptionService.deriveVerificationSubkeys(SUBKEY_PURPOSE), null, clock, secureRandom);
	}

	AltchaService(byte[] hmacKey, Clock clock, SecureRandom secureRandom) {
		this(hmacKey != null ? List.of(hmacKey) : List.of(), null, clock, secureRandom);
	}

	AltchaService(List<byte[]> verificationHmacKeys, Clock clock, SecureRandom secureRandom) {
		this(verificationHmacKeys, null, clock, secureRandom);
	}

	AltchaService(
			List<byte[]> verificationHmacKeys,
			@Nullable AltchaReplayRepository replayRepository,
			Clock clock,
			SecureRandom secureRandom
	) {
		if (verificationHmacKeys == null || verificationHmacKeys.isEmpty()) {
			throw new IllegalArgumentException("At least one ALTCHA HMAC key is required");
		}
		List<byte[]> cloned = new ArrayList<>(verificationHmacKeys.size());
		for (byte[] key : verificationHmacKeys) {
			if (key == null || key.length < 16) {
				throw new IllegalArgumentException("ALTCHA HMAC key must be at least 16 bytes");
			}
			cloned.add(key.clone());
		}
		this.verificationHmacKeys = List.copyOf(cloned);
		this.replayRepository = replayRepository;
		this.clock = clock != null ? clock : Clock.systemUTC();
		this.secureRandom = secureRandom != null ? secureRandom : new SecureRandom();
		this.localUnitTestReplayCache = replayRepository == null
				? Caffeine.newBuilder()
						.maximumSize(REPLAY_CACHE_MAX_SIZE)
						.expireAfterWrite(REPLAY_CACHE_TTL)
						.build()
				: null;
	}

	@Override
	public BotDetectionProvider provider() {
		return BotDetectionProvider.ALTCHA;
	}

	public AltchaChallenge generateChallenge(UUID realmId, TurnstileFlow flow, RealmAttackProtection settings) {
		int maxNumber = Math.max(
				RealmAttackProtection.MIN_ALTCHA_DIFFICULTY,
				Math.min(settings.altchaDifficulty(), RealmAttackProtection.MAX_ALTCHA_DIFFICULTY)
		);
		int ttlSeconds = Math.max(
				RealmAttackProtection.MIN_ALTCHA_TTL_SECONDS,
				Math.min(settings.altchaChallengeTtlSeconds(), RealmAttackProtection.MAX_ALTCHA_TTL_SECONDS)
		);
		return generateChallengeInternal(realmId, flow, maxNumber, ttlSeconds);
	}

	AltchaChallenge generateChallengeInternal(UUID realmId, TurnstileFlow flow, int maxNumber, int ttlSeconds) {
		byte[] saltBytes = new byte[SALT_RANDOM_BYTES];
		this.secureRandom.nextBytes(saltBytes);
		long expiresEpoch = Instant.now(this.clock).getEpochSecond() + ttlSeconds;
		String salt = HEX.formatHex(saltBytes)
				+ "?expires=" + expiresEpoch
				+ "&realm=" + realmId
				+ "&flow=" + flow.actionName();
		int secretNumber = this.secureRandom.nextInt(1, maxNumber + 1);
		String challenge = sha256Hex(salt + secretNumber);
		String signature = hmacSha256Hex(challenge);
		return new AltchaChallenge(ALGORITHM, challenge, maxNumber, salt, signature);
	}

	public String serializeChallengeJson(AltchaChallenge challenge) {
		ObjectNode node = this.jsonMapper.createObjectNode();
		node.put("algorithm", challenge.algorithm());
		node.put("challenge", challenge.challenge());
		node.put("maxnumber", challenge.maxnumber());
		node.put("salt", challenge.salt());
		node.put("signature", challenge.signature());
		return this.jsonMapper.writeValueAsString(node);
	}

	@Override
	public TurnstileService.TurnstileVerificationResult verify(
			RealmAttackProtection settings,
			TurnstileFlow flow,
			String token,
			String remoteIp
	) {
		if (token == null || token.isBlank()) {
			return TurnstileService.TurnstileVerificationResult.rejected("missing_token");
		}
		String trimmed = token.trim();
		if (trimmed.length() > MAX_PAYLOAD_LENGTH) {
			return TurnstileService.TurnstileVerificationResult.rejected("invalid_payload");
		}

		JsonNode root;
		try {
			byte[] decoded = Base64.getDecoder().decode(trimmed);
			root = this.jsonMapper.readTree(decoded);
		}
		catch (RuntimeException ex) {
			return TurnstileService.TurnstileVerificationResult.rejected("invalid_payload");
		}

		if (root == null || !root.isObject()) {
			return TurnstileService.TurnstileVerificationResult.rejected("invalid_payload");
		}

		String algorithm = textValue(root, "algorithm");
		String challenge = textValue(root, "challenge");
		String salt = textValue(root, "salt");
		String signature = textValue(root, "signature");
		JsonNode numberNode = root.get("number");
		if (!ALGORITHM.equals(algorithm)
				|| isBlank(challenge)
				|| isBlank(salt)
				|| isBlank(signature)
				|| numberNode == null
				|| !numberNode.isIntegralNumber()
				|| !numberNode.canConvertToLong()) {
			return TurnstileService.TurnstileVerificationResult.rejected("invalid_payload");
		}

		long number = numberNode.asLong();
		if (number < 0 || number > RealmAttackProtection.MAX_ALTCHA_DIFFICULTY) {
			return TurnstileService.TurnstileVerificationResult.rejected("invalid_solution");
		}

		Map<String, String> saltParams = parseSaltParams(salt);
		String expiresRaw = saltParams.get("expires");
		String saltRealm = saltParams.get("realm");
		String saltFlow = saltParams.get("flow");
		if (isBlank(expiresRaw) || isBlank(saltRealm) || isBlank(saltFlow)) {
			return TurnstileService.TurnstileVerificationResult.rejected("invalid_payload");
		}

		long expiresEpoch;
		try {
			expiresEpoch = Long.parseLong(expiresRaw);
		}
		catch (NumberFormatException ex) {
			return TurnstileService.TurnstileVerificationResult.rejected("invalid_payload");
		}

		Instant now = Instant.now(this.clock);
		if (now.getEpochSecond() > expiresEpoch) {
			return TurnstileService.TurnstileVerificationResult.rejected("challenge_expired");
		}
		if (!settings.realmId().toString().equals(saltRealm)) {
			return TurnstileService.TurnstileVerificationResult.rejected("realm_mismatch");
		}
		if (!flow.actionName().equals(saltFlow)) {
			return TurnstileService.TurnstileVerificationResult.rejected("action_mismatch");
		}

		String matchedSignature = null;
		for (byte[] key : this.verificationHmacKeys) {
			String candidateSignature = hmacSha256Hex(key, challenge);
			if (constantTimeEqualsHex(candidateSignature, signature) && matchedSignature == null) {
				matchedSignature = candidateSignature;
			}
		}
		if (matchedSignature == null) {
			return TurnstileService.TurnstileVerificationResult.rejected("invalid_signature");
		}

		String computedChallenge = sha256Hex(salt + number);
		if (!constantTimeEqualsHex(computedChallenge, challenge)) {
			return TurnstileService.TurnstileVerificationResult.rejected("invalid_solution");
		}

		if (this.replayRepository != null) {
			boolean fresh = this.replayRepository.markConsumedIfUnused(
					settings.realmId(),
					computedChallenge,
					Instant.ofEpochSecond(expiresEpoch),
					now
			);
			if (!fresh) {
				return TurnstileService.TurnstileVerificationResult.rejected("replay_detected");
			}
		}
		else {
			AtomicBoolean fresh = new AtomicBoolean(false);
			this.localUnitTestReplayCache.get(settings.realmId() + ":" + computedChallenge, ignored -> {
				fresh.set(true);
				return Boolean.TRUE;
			});
			if (!fresh.get()) {
				return TurnstileService.TurnstileVerificationResult.rejected("replay_detected");
			}
		}

		return TurnstileService.TurnstileVerificationResult.ALLOWED;
	}

	@Override
	public BotProviderTestResult testConfiguration(RealmAttackProtection settings) {
		AltchaChallenge challenge = generateChallengeInternal(settings.realmId(), TurnstileFlow.LOGIN, 100, 60);
		String expectedSig = hmacSha256Hex(challenge.challenge());
		boolean ok = constantTimeEqualsHex(expectedSig, challenge.signature());
		return new BotProviderTestResult(
				ok,
				ok,
				ok ? "admin.attackProtection.bot.test.altchaOk" : "admin.attackProtection.bot.test.failed",
				ok ? 200 : 500
		);
	}

	String encodeSolutionForTest(AltchaChallenge challenge, int number) {
		ObjectNode node = this.jsonMapper.createObjectNode();
		node.put("algorithm", challenge.algorithm());
		node.put("challenge", challenge.challenge());
		node.put("number", number);
		node.put("salt", challenge.salt());
		node.put("signature", challenge.signature());
		byte[] bytes = this.jsonMapper.writeValueAsString(node).getBytes(StandardCharsets.UTF_8);
		return Base64.getEncoder().encodeToString(bytes);
	}

	String sha256Hex(String input) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return HEX.formatHex(digest.digest(input.getBytes(StandardCharsets.UTF_8)));
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
		}
	}

	String hmacSha256Hex(String data) {
		return hmacSha256Hex(this.verificationHmacKeys.getFirst(), data);
	}

	private static String hmacSha256Hex(byte[] key, String data) {
		try {
			Mac mac = Mac.getInstance("HmacSHA256");
			mac.init(new SecretKeySpec(key, "HmacSHA256"));
			return HEX.formatHex(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("HmacSHA256 algorithm unavailable", ex);
		}
	}

	private static boolean constantTimeEqualsHex(String expectedHex, String actualHex) {
		if (expectedHex == null || actualHex == null) {
			return false;
		}
		byte[] expected = expectedHex.toLowerCase(java.util.Locale.ROOT).getBytes(StandardCharsets.UTF_8);
		byte[] actual = actualHex.toLowerCase(java.util.Locale.ROOT).getBytes(StandardCharsets.UTF_8);
		return MessageDigest.isEqual(expected, actual);
	}

	private static Map<String, String> parseSaltParams(String salt) {
		int qIdx = salt.indexOf('?');
		if (qIdx < 0 || qIdx == salt.length() - 1) {
			return Map.of();
		}
		Map<String, String> map = new LinkedHashMap<>();
		String query = salt.substring(qIdx + 1);
		for (String part : query.split("&")) {
			int eqIdx = part.indexOf('=');
			if (eqIdx > 0 && eqIdx < part.length() - 1) {
				map.put(part.substring(0, eqIdx), part.substring(eqIdx + 1));
			}
		}
		return map;
	}

	private static String textValue(JsonNode root, String field) {
		JsonNode node = root.get(field);
		return (node != null && node.isString()) ? node.asString() : null;
	}

	private static boolean isBlank(String value) {
		return value == null || value.isBlank();
	}

	public record AltchaChallenge(
			String algorithm,
			String challenge,
			int maxnumber,
			String salt,
			String signature
	) {
	}

}
