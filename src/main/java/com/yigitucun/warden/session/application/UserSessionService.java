package com.yigitucun.warden.session.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.oauth2.application.OAuth2AuthorizationCleanupService;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.session.infrastructure.UserSessionQueryRepository;
import com.yigitucun.warden.session.infrastructure.UserSessionRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class UserSessionService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	private static final int MAX_PAGE_SIZE = 100;
	private static final int MAX_IP_LENGTH = 64;
	private static final int MAX_USER_AGENT_LENGTH = 512;
	private static final Duration TOUCH_THRESHOLD = Duration.ofSeconds(60);

	private final UserSessionRepository userSessionRepository;
	private final UserSessionQueryRepository userSessionQueryRepository;
	private final UserService userService;
	private final OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService;
	private final Clock clock;

	@Autowired
	public UserSessionService(
			UserSessionRepository userSessionRepository,
			UserSessionQueryRepository userSessionQueryRepository,
			UserService userService,
			OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService
	) {
		this(userSessionRepository, userSessionQueryRepository, userService, oauth2AuthorizationCleanupService, Clock.systemUTC());
	}

	UserSessionService(
			UserSessionRepository userSessionRepository,
			UserService userService,
			OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService,
			Clock clock
	) {
		this(userSessionRepository, null, userService, oauth2AuthorizationCleanupService, clock);
	}

	UserSessionService(
			UserSessionRepository userSessionRepository,
			UserSessionQueryRepository userSessionQueryRepository,
			UserService userService,
			OAuth2AuthorizationCleanupService oauth2AuthorizationCleanupService,
			Clock clock
	) {
		this.userSessionRepository = userSessionRepository;
		this.userSessionQueryRepository = userSessionQueryRepository;
		this.userService = userService;
		this.oauth2AuthorizationCleanupService = oauth2AuthorizationCleanupService;
		this.clock = clock;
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

		return this.userSessionRepository.findBySessionId(sessionId)
				.map(existing -> this.userSessionRepository.save(existing.withLastAccessedAt(now)))
				.orElseGet(() -> this.userSessionRepository.save(
						UserSession.create(realmId, userId, sessionId, normalizedIp, normalizedUa, now)
				));
	}

	public List<UserSession> findActiveByRealm(UUID realmId) {
		requireRealmId(realmId);
		return this.userSessionRepository.findAllByRealmIdAndRevokedAtIsNullOrderByCreatedAtDesc(realmId);
	}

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

	public List<UserSession> findActiveByUser(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireUserId(userId);
		return this.userSessionRepository.findAllByRealmIdAndUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(realmId, userId);
	}

	public boolean isRevoked(String sessionId) {
		if (sessionId == null || sessionId.isBlank()) {
			return false;
		}
		return this.userSessionRepository.findBySessionId(sessionId)
				.map(UserSession::isRevoked)
				.orElse(false);
	}

	@Transactional
	public void touchSession(String sessionId) {
		if (sessionId == null || sessionId.isBlank()) {
			return;
		}
		Instant now = now();
		this.userSessionRepository.findBySessionId(sessionId).ifPresent(session -> {
			if (!session.isRevoked() && Duration.between(session.lastAccessedAt(), now).compareTo(TOUCH_THRESHOLD) >= 0) {
				this.userSessionRepository.save(session.withLastAccessedAt(now));
			}
		});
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
			}
		});
	}

	@Transactional
	public UserSession revokeSession(UUID realmId, UUID sessionRecordId) {
		requireRealmId(realmId);
		if (sessionRecordId == null) {
			throw new IllegalArgumentException("Session record ID must not be null");
		}
		UserSession existing = this.userSessionRepository.findByRealmIdAndId(realmId, sessionRecordId)
				.orElseThrow(() -> new UserSessionNotFoundException("Session not found: " + sessionRecordId));
		if (existing.isRevoked()) {
			return existing;
		}
		return this.userSessionRepository.save(existing.withRevoked(now()));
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
		if (existing.isRevoked()) {
			return existing;
		}
		return this.userSessionRepository.save(existing.withRevoked(now()));
	}

	@Transactional
	public int revokeAllUserSessions(UUID realmId, UUID userId) {
		requireRealmId(realmId);
		requireUserId(userId);
		User user = this.userService.getById(realmId, userId);
		Instant now = now();

		List<UserSession> activeSessions = this.userSessionRepository
				.findAllByRealmIdAndUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(realmId, user.id());
		for (UserSession session : activeSessions) {
			this.userSessionRepository.save(session.withRevoked(now));
		}
		this.oauth2AuthorizationCleanupService.revokeAllForUser(realmId, user.username());
		return activeSessions.size();
	}

	@Transactional
	public int revokeOtherUserSessions(UUID realmId, UUID userId, String keepSessionId) {
		requireRealmId(realmId);
		requireUserId(userId);
		User user = this.userService.getById(realmId, userId);
		Instant now = now();

		List<UserSession> activeSessions = this.userSessionRepository
				.findAllByRealmIdAndUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(realmId, user.id());
		int revokedCount = 0;
		for (UserSession session : activeSessions) {
			if (keepSessionId != null && keepSessionId.equals(session.sessionId())) {
				continue;
			}
			this.userSessionRepository.save(session.withRevoked(now));
			revokedCount++;
		}
		return revokedCount;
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
