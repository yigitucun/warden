package com.yigitucun.warden.token.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

import com.yigitucun.warden.token.domain.ActionTokenType;
import com.yigitucun.warden.token.domain.UserActionToken;
import com.yigitucun.warden.token.infrastructure.UserActionTokenRepository;
import com.yigitucun.warden.user.application.UserService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class ActionTokenService {

	private static final int RAW_TOKEN_BYTES = 32;

	private final UserActionTokenRepository repository;
	private final UserService userService;
	private final SecureRandom secureRandom;
	private final Clock clock;

	@Autowired
	public ActionTokenService(UserActionTokenRepository repository, UserService userService) {
		this(repository, userService, new SecureRandom(), Clock.systemUTC());
	}

	ActionTokenService(
			UserActionTokenRepository repository,
			UserService userService,
			SecureRandom secureRandom,
			Clock clock
	) {
		this.repository = repository;
		this.userService = userService;
		this.secureRandom = secureRandom;
		this.clock = clock;
	}

	@Transactional
	public IssuedActionToken issueToken(UUID realmId, UUID userId, ActionTokenType tokenType) {
		return issueToken(realmId, userId, tokenType, null);
	}

	@Transactional
	public IssuedActionToken issueToken(
			UUID realmId,
			UUID userId,
			ActionTokenType tokenType,
			java.time.Duration customTtl
	) {
		requireRealmId(realmId);
		requireUserId(userId);
		requireTokenType(tokenType);

		this.userService.getById(realmId, userId);

		Instant now = now();
		this.repository.invalidateUnusedForUserAndType(realmId, userId, tokenType, now);

		String rawToken = generateRawToken();
		String tokenHash = sha256Hex(rawToken);
		java.time.Duration effectiveTtl = (customTtl != null && !customTtl.isZero() && !customTtl.isNegative())
				? customTtl
				: tokenType.ttl();
		Instant expiresAt = now.plus(effectiveTtl);

		UserActionToken saved = this.repository.save(
				UserActionToken.create(realmId, userId, tokenType, tokenHash, expiresAt, now)
		);
		return new IssuedActionToken(saved, rawToken);
	}

	public UserActionToken verifyToken(UUID realmId, ActionTokenType expectedType, String rawToken) {
		requireRealmId(realmId);
		requireTokenType(expectedType);
		if (rawToken == null || rawToken.isBlank()) {
			throw new InvalidActionTokenException("Action token must not be blank");
		}
		String tokenHash = sha256Hex(rawToken.trim());
		UserActionToken token = this.repository.findByRealmIdAndTokenHash(realmId, tokenHash)
				.orElseThrow(() -> new InvalidActionTokenException("Action token is invalid"));

		Instant now = now();
		if (token.tokenType() != expectedType || token.isUsed() || token.isExpired(now)) {
			throw new InvalidActionTokenException("Action token is invalid or expired");
		}
		return token;
	}

	@Transactional
	public UserActionToken consumeToken(UUID realmId, ActionTokenType expectedType, String rawToken) {
		UserActionToken token = verifyToken(realmId, expectedType, rawToken);
		Instant now = now();
		if (!this.repository.markUsedIfUnused(realmId, token.id(), now)) {
			throw new InvalidActionTokenException("Action token is invalid or expired");
		}
		return token.withUsedAt(now);
	}

	static String sha256Hex(String rawToken) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(hash);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm not available", ex);
		}
	}

	private String generateRawToken() {
		byte[] bytes = new byte[RAW_TOKEN_BYTES];
		this.secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static void requireUserId(UUID userId) {
		if (userId == null) {
			throw new IllegalArgumentException("User ID must not be null");
		}
	}

	private static void requireTokenType(ActionTokenType tokenType) {
		if (tokenType == null) {
			throw new IllegalArgumentException("Action token type must not be null");
		}
	}

}
