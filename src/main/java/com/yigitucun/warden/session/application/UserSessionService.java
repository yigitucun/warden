package com.yigitucun.warden.session.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.oauth2.application.BackChannelLogoutService;
import com.yigitucun.warden.oauth2.application.OAuth2AuthorizationCleanupService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.session.infrastructure.UserSessionQueryRepository;
import com.yigitucun.warden.session.infrastructure.UserSessionRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class UserSessionService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int MAX_ACTIVE_SESSIONS_PER_USER = 200;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int MAX_IP_LENGTH = 64;
	private static final int MAX_USER_AGENT_LENGTH = 512;
	private static final Duration TOUCH_THRESHOLD = Duration.ofSeconds(60);

	private final UserSessionRepository userSessionRepository;
	private final UserSessionQueryRepository userSessionQueryRepository;
	private final UserService userService;
	private final OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService;
	private final @Nullable BackChannelLogoutService backChannelLogoutService;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	@Autowired
	public UserSessionService(
			UserSessionRepository userSessionRepository,
			UserSessionQueryRepository userSessionQueryRepository,
			UserService userService,
			OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService,
			@Nullable BackChannelLogoutService backChannelLogoutService,
			PlatformTransactionManager transactionManager
	) {
		this(
				userSessionRepository,
				userSessionQueryRepository,
				userService,
				oauth2AuthorizationCleanupService,
				backChannelLogoutService,
				Clock.systemUTC(),
				transactionManager
		);
	}

	UserSessionService(
			UserSessionRepository userSessionRepository,
			UserSessionQueryRepository userSessionQueryRepository,
			UserService userService,
			OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService,
			Clock clock
	) {
		this(userSessionRepository, userSessionQueryRepository, userService, oauth2AuthorizationCleanupService,
				null, clock, null);
	}

	UserSessionService(
			UserSessionRepository userSessionRepository,
			UserSessionQueryRepository userSessionQueryRepository,
			UserService userService,
			OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this(userSessionRepository, userSessionQueryRepository, userService, oauth2AuthorizationCleanupService,
				null, clock, transactionManager);
	}

	UserSessionService(
			UserSessionRepository userSessionRepository,
			UserSessionQueryRepository userSessionQueryRepository,
			UserService userService,
			OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService,
			@Nullable BackChannelLogoutService backChannelLogoutService,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this.userSessionRepository = userSessionRepository;
		this.userSessionQueryRepository = userSessionQueryRepository;
		this.userService = userService;
		this.oauth2AuthorizationCleanupService = oauth2AuthorizationCleanupService;
		this.backChannelLogoutService = backChannelLogoutService;
		this.clock = clock;
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
	}

	@Transactional
	public UserSession recordSession(
			UUID realmId,
			UUID userId,
			String sessionId,
			String ipAddress,
			String userAgent
	) {
		requireRealmId(realmId);
		requireUserId(userId);
		if (sessionId == null || sessionId.isBlank()) {
			throw new IllegalArgumentException("Session ID must not be blank");
		}
		Instant now = now();
		String normalizedIp = trimToNull(ipAddress, MAX_IP_LENGTH);
		String normalizedUa = trimToNull(userAgent, MAX_USER_AGENT_LENGTH);

		return this.userSessionQueryRepository.upsertSession(
				realmId,
				userId,
				sessionId,
				normalizedIp,
				normalizedUa,
				now
		);
	}

	@Transactional(readOnly = true)
	public long countActiveByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.userSessionQueryRepository.countActiveByRealm(realmId, null);
	}

	@Transactional(readOnly = true)
	public UserSessionPage findActivePageByRealm(UUID realmId, String searchQuery, int page, int pageSize) {
		requireRealmId(realmId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedQuery = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();

		long totalItems = this.userSessionQueryRepository.countActiveByRealm(realmId, normalizedQuery);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<UserSession> items = totalItems == 0
				? List.of()
				: this.userSessionQueryRepository.findActiveByRealm(realmId, normalizedQuery, safeSize, effectivePage * safeSize);

		return new UserSessionPage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	@Transactional(readOnly = true)
	public List<UserSession> findActiveByUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireUserId(userId);
		return this.userSessionQueryRepository.findActiveByUser(realmId, userId, MAX_ACTIVE_SESSIONS_PER_USER);
	}

	@Transactional(readOnly = true)
	public boolean isRevoked(String sessionId) {
		if (sessionId == null || sessionId.isBlank()) {
			return true;
		}
		return this.userSessionQueryRepository.findSessionValidation(sessionId)
				.map(row -> row.revokedAt() != null || !row.userEnabled())
				.orElse(true);
	}

	/**
	 * Performs a single fail-closed lookup joining {@code user_sessions} and {@code users} to
	 * verify that the tracking row exists, is not revoked, and belongs to an enabled user, and
	 * conditionally updates {@code last_accessed_at} only when at least 60 seconds have elapsed.
	 *
	 * @return {@code true} if the session is invalid/revoked (fail-closed), {@code false} if valid
	 */
	public boolean checkRevokedAndTouch(String sessionId) {
		return checkRevokedAndTouchInternal(null, null, sessionId);
	}

	/**
	 * Fail-closed session validation that additionally verifies the tracked {@code user_sessions}
	 * row matches the authenticated principal's {@code realmId} and {@code userId}.
	 *
	 * @return {@code true} if the session is invalid/revoked (fail-closed), {@code false} if valid
	 */
	public boolean checkRevokedAndTouch(UUID expectedRealmId, UUID expectedUserId, String sessionId) {
		if (expectedRealmId == null || expectedUserId == null) {
			return true;
		}
		return checkRevokedAndTouchInternal(expectedRealmId, expectedUserId, sessionId);
	}

	private boolean checkRevokedAndTouchInternal(
			@Nullable UUID expectedRealmId,
			@Nullable UUID expectedUserId,
			String sessionId
	) {
		if (sessionId == null || sessionId.isBlank()) {
			return true;
		}
		Optional<UserSessionQueryRepository.SessionValidationRow> found =
				this.readTx.execute(status -> this.userSessionQueryRepository.findSessionValidation(sessionId));
		if (found == null || found.isEmpty()) {
			return true;
		}
		UserSessionQueryRepository.SessionValidationRow session = found.get();
		if (session.revokedAt() != null || !session.userEnabled()) {
			return true;
		}
		if (expectedRealmId != null && !expectedRealmId.equals(session.realmId())) {
			return true;
		}
		if (expectedUserId != null && !expectedUserId.equals(session.userId())) {
			return true;
		}
		Instant now = now();
		if (Duration.between(session.lastAccessedAt(), now).compareTo(TOUCH_THRESHOLD) >= 0) {
			Instant staleCutoff = now.minus(TOUCH_THRESHOLD);
			this.writeTx.executeWithoutResult(status ->
					this.userSessionQueryRepository.touchIfStale(session.realmId(), sessionId, now, staleCutoff));
		}
		return false;
	}

	@Transactional
	public void touchSession(String sessionId) {
		if (sessionId == null || sessionId.isBlank()) {
			return;
		}
		this.userSessionRepository.findBySessionId(sessionId).ifPresent(session -> {
			if (!session.isRevoked()) {
				Instant now = now();
				this.userSessionQueryRepository.touchIfStale(
						session.realmId(), sessionId, now, now.minus(TOUCH_THRESHOLD));
			}
		});
	}

	@Transactional(readOnly = true)
	public Optional<String> findActiveOidcSid(UUID realmId, String sessionId) {
		if (realmId == null || sessionId == null || sessionId.isBlank()) {
			return Optional.empty();
		}
		return this.userSessionQueryRepository.findActiveOidcSid(realmId, sessionId);
	}

	@Transactional
	public void revokeBySessionId(String sessionId) {
		if (sessionId == null || sessionId.isBlank()) {
			return;
		}
		Instant now = now();
		this.userSessionRepository.findBySessionId(sessionId).ifPresent(session -> {
			if (!session.isRevoked()) {
				this.userSessionRepository.save(session.withRevoked(now));
				enqueueBackChannelLogoutForSingleSession(session);
			}
		});
		this.userSessionQueryRepository.deleteSpringSessionBySessionId(sessionId);
	}

	@Transactional
	public UserSession revokeSession(UUID realmId, UUID sessionRecordId) {
		requireRealmId(realmId);
		if (sessionRecordId == null) {
			throw new IllegalArgumentException("Session record ID must not be null");
		}
		UserSession existing = this.userSessionRepository.findByRealmIdAndId(realmId, sessionRecordId)
				.orElseThrow(() -> new UserSessionNotFoundException("Session not found: " + sessionRecordId));
		UserSession result;
		if (existing.isRevoked()) {
			result = existing;
		}
		else {
			result = this.userSessionRepository.save(existing.withRevoked(now()));
			enqueueBackChannelLogoutForSingleSession(existing);
		}
		this.userSessionQueryRepository.deleteSpringSessionBySessionId(existing.sessionId());
		return result;
	}

	@Transactional
	public UserSession revokeUserSession(UUID realmId, UUID userId, UUID sessionRecordId) {
		requireRealmId(realmId);
		requireUserId(userId);
		if (sessionRecordId == null) {
			throw new IllegalArgumentException("Session record ID must not be null");
		}
		UserSession existing = this.userSessionRepository.findByRealmIdAndId(realmId, sessionRecordId)
				.filter(session -> userId.equals(session.userId()))
				.orElseThrow(() -> new UserSessionNotFoundException("Session not found: " + sessionRecordId));
		UserSession result;
		if (existing.isRevoked()) {
			result = existing;
		}
		else {
			result = this.userSessionRepository.save(existing.withRevoked(now()));
			enqueueBackChannelLogoutForSingleSession(existing);
		}
		this.userSessionQueryRepository.deleteSpringSessionBySessionId(existing.sessionId());
		return result;
	}

	@Transactional
	public int revokeAllUserSessions(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireUserId(userId);
		User user = this.userService.getById(realmId, userId);
		List<String> revokedOidcSids = this.userSessionQueryRepository.revokeAllActiveForUserReturningOidcSids(
				realmId, user.id(), now());
		this.userSessionQueryRepository.deleteRevokedSpringSessionsForUser(realmId, user.id());
		if (this.backChannelLogoutService != null) {
			this.backChannelLogoutService.enqueueForUser(realmId, user.id(), user.username(), revokedOidcSids);
		}
		this.oauth2AuthorizationCleanupService.revokeAllForUser(realmId, user.username());
		return revokedOidcSids.size();
	}

	@Transactional
	public int revokeOtherUserSessions(UUID realmId, UUID userId, String keepSessionId) {
		requireRealmId(realmId);
		requireUserId(userId);
		User user = this.userService.getById(realmId, userId);
		List<String> revokedOidcSids = this.userSessionQueryRepository.revokeOtherActiveForUserReturningOidcSids(
				realmId, user.id(), keepSessionId, now());
		this.userSessionQueryRepository.deleteRevokedSpringSessionsForUser(realmId, user.id());
		if (this.backChannelLogoutService != null && !revokedOidcSids.isEmpty()) {
			this.backChannelLogoutService.enqueueForSessions(realmId, user.id(), user.username(), revokedOidcSids);
		}
		return revokedOidcSids.size();
	}

	private void enqueueBackChannelLogoutForSingleSession(UserSession session) {
		if (this.backChannelLogoutService == null || session.oidcSid() == null || session.oidcSid().isBlank()) {
			return;
		}
		String username = this.userService.findById(session.realmId(), session.userId())
				.map(User::username)
				.orElse(null);
		this.backChannelLogoutService.enqueueForSession(
				session.realmId(),
				session.userId(),
				username,
				session.oidcSid()
		);
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static TransactionOperations createReadTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate template = new TransactionTemplate(transactionManager);
		template.setReadOnly(true);
		return template;
	}

	private static TransactionOperations createWriteTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		return new TransactionTemplate(transactionManager);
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

	private static String trimToNull(String value, int maxLength) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		if (trimmed.isEmpty()) {
			return null;
		}
		return trimmed.length() <= maxLength ? trimmed : trimmed.substring(0, maxLength);
	}

}
