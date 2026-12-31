package com.yigitucun.warden.scim.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimPrincipal;
import com.yigitucun.warden.scim.domain.ScimToken;
import com.yigitucun.warden.scim.infrastructure.ScimTokenRepository;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages SCIM 2.0 bearer tokens (creation, listing, revocation, permanent deletion, and stateless authentication).
 * Raw bearer tokens are returned once on creation; PostgreSQL stores only their lowercase hex SHA-256 hash.
 */
@Service
@Transactional(readOnly = true)
public class ScimTokenService {

	private static final int TOKEN_RANDOM_BYTES = 32;
	private static final int VISIBLE_PREFIX_LENGTH = 14;
	private static final int MAX_RAW_TOKEN_LENGTH = 256;
	private static final int MAX_CREATED_BY_LENGTH = 255;
	static final Duration LAST_USED_TOUCH_THRESHOLD = Duration.ofSeconds(60);

	private final ScimTokenRepository tokenRepository;
	private final RealmService realmService;
	private final OrganizationService organizationService;
	private final @Nullable AuditLogService auditLogService;
	private final SecureRandom secureRandom;
	private final Clock clock;

	@Autowired
	public ScimTokenService(
			ScimTokenRepository tokenRepository,
			RealmService realmService,
			OrganizationService organizationService,
			AuditLogService auditLogService
	) {
		this(tokenRepository, realmService, organizationService, auditLogService, new SecureRandom(), Clock.systemUTC());
	}

	ScimTokenService(
			ScimTokenRepository tokenRepository,
			RealmService realmService,
			OrganizationService organizationService,
			@Nullable AuditLogService auditLogService,
			SecureRandom secureRandom,
			Clock clock
	) {
		this.tokenRepository = tokenRepository;
		this.realmService = realmService;
		this.organizationService = organizationService;
		this.auditLogService = auditLogService;
		this.secureRandom = secureRandom;
		this.clock = clock;
	}

	@Transactional
	public ScimTokenCreated createToken(
			UUID realmId,
			@Nullable UUID organizationId,
			String name,
			@Nullable Instant expiresAt,
			@Nullable String createdBy
	) {
		return createToken(realmId, organizationId, name, expiresAt, null, createdBy, null, null);
	}

	@Transactional
	public ScimTokenCreated createToken(
			UUID realmId,
			@Nullable UUID organizationId,
			String name,
			@Nullable Instant expiresAt,
			@Nullable UUID actorUserId,
			@Nullable String createdBy,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		requireId(realmId, "Realm ID");
		this.realmService.getById(realmId);
		if (organizationId != null) {
			this.organizationService.getById(realmId, organizationId);
		}
		String normalizedName = normalizeName(name);
		String normalizedCreatedBy = normalizeOptionalText(createdBy, MAX_CREATED_BY_LENGTH);
		Instant now = now();
		Instant normalizedExpiresAt = expiresAt != null ? expiresAt.truncatedTo(ChronoUnit.MICROS) : null;
		if (normalizedExpiresAt != null && !normalizedExpiresAt.isAfter(now)) {
			throw new IllegalArgumentException("SCIM token expiry must be in the future");
		}

		byte[] randomBytes = new byte[TOKEN_RANDOM_BYTES];
		this.secureRandom.nextBytes(randomBytes);
		String rawToken = ScimConstants.TOKEN_PREFIX
				+ Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
		String tokenPrefix = rawToken.substring(0, Math.min(VISIBLE_PREFIX_LENGTH, rawToken.length()));
		String tokenHash = hashToken(rawToken);

		ScimToken toSave = new ScimToken(
				UUID.randomUUID(),
				realmId,
				organizationId,
				normalizedName,
				tokenPrefix,
				tokenHash,
				true,
				normalizedExpiresAt,
				null,
				normalizedCreatedBy,
				now,
				null
		);
		ScimToken saved = this.tokenRepository.insert(toSave);

		if (this.auditLogService != null) {
			String details = "name=" + saved.name()
					+ ", prefix=" + saved.tokenPrefix()
					+ (organizationId != null ? ", organizationId=" + organizationId : ", scope=realm");
			this.auditLogService.record(
					realmId,
					actorUserId,
					normalizedCreatedBy,
					AuditAction.SCIM_TOKEN_CREATED,
					"SCIM_TOKEN",
					saved.id().toString(),
					normalizeOptionalText(ipAddress, 64),
					normalizeOptionalText(userAgent, 512),
					details
			);
		}
		return new ScimTokenCreated(saved, rawToken);
	}

	/**
	 * Authenticates a raw SCIM bearer token strictly within {@code realmId}.
	 * Returns empty for any invalid, wrong-realm, disabled, revoked, or expired token without leaking details.
	 */
	@Transactional
	public Optional<ScimPrincipal> authenticate(UUID realmId, @Nullable String rawBearerToken) {
		if (realmId == null || rawBearerToken == null || rawBearerToken.isBlank()) {
			return Optional.empty();
		}
		String candidate = rawBearerToken.trim();
		if (candidate.length() > MAX_RAW_TOKEN_LENGTH || !candidate.startsWith(ScimConstants.TOKEN_PREFIX)) {
			return Optional.empty();
		}

		String expectedHash = hashToken(candidate);
		Optional<ScimToken> found = this.tokenRepository.findByRealmIdAndTokenHash(realmId, expectedHash);
		if (found.isEmpty()) {
			return Optional.empty();
		}
		ScimToken token = found.get();

		// Constant-time hash verification plus strict realm and lifecycle checks.
		boolean hashMatches = MessageDigest.isEqual(
				expectedHash.getBytes(StandardCharsets.US_ASCII),
				token.tokenHash().getBytes(StandardCharsets.US_ASCII)
		);
		Instant now = now();
		if (!hashMatches || !realmId.equals(token.realmId()) || !token.isActive(now)) {
			return Optional.empty();
		}

		if (token.lastUsedAt() == null
				|| Duration.between(token.lastUsedAt(), now).compareTo(LAST_USED_TOUCH_THRESHOLD) >= 0) {
			Instant staleCutoff = now.minus(LAST_USED_TOUCH_THRESHOLD);
			this.tokenRepository.touchLastUsedIfStale(realmId, token.id(), now, staleCutoff);
		}

		return Optional.of(new ScimPrincipal(
				token.id(),
				token.realmId(),
				token.organizationId(),
				token.name()
		));
	}

	public List<ScimToken> listByRealm(UUID realmId) {
		requireId(realmId, "Realm ID");
		return this.tokenRepository.findAllByRealmId(realmId);
	}

	public List<ScimToken> listByRealmAndOrganization(UUID realmId, @Nullable UUID organizationId) {
		requireId(realmId, "Realm ID");
		return this.tokenRepository.findAllByRealmIdAndOrganizationId(realmId, organizationId);
	}

	public Optional<ScimToken> findById(UUID realmId, UUID tokenId) {
		requireId(realmId, "Realm ID");
		if (tokenId == null) {
			return Optional.empty();
		}
		return this.tokenRepository.findByRealmIdAndId(realmId, tokenId);
	}

	@Transactional
	public boolean revokeToken(UUID realmId, UUID tokenId, @Nullable String actorUsername) {
		return revokeToken(realmId, tokenId, null, actorUsername, null, null);
	}

	@Transactional
	public boolean revokeToken(
			UUID realmId,
			UUID tokenId,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		requireId(realmId, "Realm ID");
		requireId(tokenId, "Token ID");
		boolean revoked = this.tokenRepository.revoke(realmId, tokenId, now());
		if (revoked && this.auditLogService != null) {
			this.auditLogService.record(
					realmId,
					actorUserId,
					normalizeOptionalText(actorUsername, 128),
					AuditAction.SCIM_TOKEN_REVOKED,
					"SCIM_TOKEN",
					tokenId.toString(),
					normalizeOptionalText(ipAddress, 64),
					normalizeOptionalText(userAgent, 512),
					"tokenId=" + tokenId
			);
		}
		return revoked;
	}

	@Transactional
	public boolean revokeToken(UUID realmId, UUID tokenId) {
		return revokeToken(realmId, tokenId, null);
	}

	@Transactional
	public ScimToken deleteToken(UUID realmId, UUID tokenId) {
		return deleteToken(realmId, tokenId, null, null, null, null);
	}

	@Transactional
	public ScimToken deleteToken(UUID realmId, UUID tokenId, @Nullable String actorUsername) {
		return deleteToken(realmId, tokenId, null, actorUsername, null, null);
	}

	/**
	 * Permanently removes a {@code REVOKED} or {@code EXPIRED} SCIM bearer token from {@code scim_tokens}.
	 * Enforces a two-step safety guard: {@code ACTIVE} tokens are rejected with {@link ScimTokenConflictException}
	 * and must be revoked before permanent deletion.
	 */
	@Transactional
	public ScimToken deleteToken(
			UUID realmId,
			UUID tokenId,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		requireId(realmId, "Realm ID");
		requireId(tokenId, "Token ID");
		ScimToken existing = this.tokenRepository.findByRealmIdAndId(realmId, tokenId)
				.orElseThrow(() -> new ScimTokenNotFoundException("SCIM token not found: " + tokenId));
		Instant now = now();
		if (existing.isActive(now)) {
			throw new ScimTokenConflictException(
					"Active SCIM token must be revoked before permanent deletion");
		}
		boolean deleted = this.tokenRepository.deleteByRealmIdAndId(realmId, tokenId);
		if (!deleted) {
			throw new ScimTokenNotFoundException("SCIM token not found: " + tokenId);
		}
		if (this.auditLogService != null) {
			String details = "tokenId=" + existing.id()
					+ ", name=" + existing.name()
					+ ", tokenPrefix=" + existing.tokenPrefix()
					+ (existing.organizationId() != null
							? ", organizationId=" + existing.organizationId()
							: ", scope=realm")
					+ ", status=" + existing.status(now);
			this.auditLogService.record(
					realmId,
					actorUserId,
					normalizeOptionalText(actorUsername, 128),
					AuditAction.SCIM_TOKEN_DELETED,
					"SCIM_TOKEN",
					existing.id().toString(),
					normalizeOptionalText(ipAddress, 64),
					normalizeOptionalText(userAgent, 512),
					details
			);
		}
		return existing;
	}

	public static String hashToken(String rawToken) {
		if (rawToken == null || rawToken.isBlank()) {
			throw new IllegalArgumentException("Raw token must not be blank");
		}
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(hash);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm not available", ex);
		}
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireId(UUID id, String fieldName) {
		if (id == null) {
			throw new IllegalArgumentException(fieldName + " must not be null");
		}
	}

	private static String normalizeName(String name) {
		if (name == null || name.isBlank()) {
			throw new IllegalArgumentException("SCIM token name must not be blank");
		}
		String trimmed = name.trim();
		if (trimmed.length() > ScimToken.MAX_NAME_LENGTH) {
			throw new IllegalArgumentException(
					"SCIM token name must not exceed " + ScimToken.MAX_NAME_LENGTH + " characters");
		}
		for (int i = 0; i < trimmed.length(); i++) {
			char c = trimmed.charAt(i);
			if (c < 0x20 || c == 0x7F) {
				throw new IllegalArgumentException("SCIM token name must not contain control characters");
			}
		}
		return trimmed;
	}

	private static @Nullable String normalizeOptionalText(@Nullable String value, int maxLength) {
		if (value == null || value.isBlank()) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.length() <= maxLength ? trimmed : trimmed.substring(0, maxLength);
	}

}
