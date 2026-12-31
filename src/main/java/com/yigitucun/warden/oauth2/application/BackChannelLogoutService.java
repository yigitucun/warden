package com.yigitucun.warden.oauth2.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDelivery;
import com.yigitucun.warden.oauth2.domain.BackChannelLogoutDeliveryStatus;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutDeliveryRepository;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutDeliveryRepository.LogoutTarget;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutDeliveryRepository.OutboxBacklogSnapshot;
import com.yigitucun.warden.oauth2.infrastructure.BackChannelLogoutHttpClient;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.SubFormat;
import com.yigitucun.warden.web.WardenPublicUrl;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.StringUtils;

/**
 * Coordinates OpenID Connect Back-Channel Logout 1.0 outbox enqueuing and asynchronous
 * multi-node-safe delivery.
 *
 * <p>Deliveries are enqueued inside the caller's database transaction and signed with fresh
 * short-lived {@code logout+jwt} tokens right before each HTTP POST attempt so retries never
 * deliver expired tokens.
 */
@Service
public class BackChannelLogoutService {

	public static final String METRIC_DELIVERY_DURATION = "warden.outbox.delivery.duration";
	public static final String METRIC_DUE_COUNT = "warden.outbox.due.count";
	public static final String METRIC_OLDEST_AGE_SECONDS = "warden.outbox.oldest.age.seconds";
	public static final String QUEUE_TAG_VALUE = "backchannel_logout";
	static final String OUTCOME_SUCCEEDED = "succeeded";
	static final String OUTCOME_RETRY = "retry";
	static final String OUTCOME_DEAD = "dead";

	private static final Logger log = LoggerFactory.getLogger(BackChannelLogoutService.class);
	private static final Duration CLAIM_LEASE_DURATION = Duration.ofMinutes(2);
	private static final Duration BACKLOG_PROBE_INTERVAL = Duration.ofSeconds(10);
	private static final Duration[] BACKOFF_SCHEDULE = new Duration[] {
			Duration.ofSeconds(10),
			Duration.ofSeconds(30),
			Duration.ofMinutes(2),
			Duration.ofMinutes(10)
	};

	private final BackChannelLogoutDeliveryRepository deliveryRepository;
	private final BackChannelLogoutTokenService tokenService;
	private final BackChannelLogoutHttpClient httpClient;
	private final BackChannelLogoutProperties properties;
	private final RealmService realmService;
	private final AuditLogService auditLogService;
	private final WardenPublicUrl publicUrl;
	private final TransactionTemplate transactionTemplate;
	private final Clock clock;
	private final @Nullable Timer succeededDeliveryTimer;
	private final @Nullable Timer retryDeliveryTimer;
	private final @Nullable Timer deadDeliveryTimer;
	private final AtomicLong cachedDueCount = new AtomicLong(0L);
	private final AtomicLong cachedOldestAgeMillis = new AtomicLong(0L);
	private final AtomicReference<@Nullable Instant> lastBacklogProbeAt = new AtomicReference<>();

	@Autowired
	public BackChannelLogoutService(
			BackChannelLogoutDeliveryRepository deliveryRepository,
			BackChannelLogoutTokenService tokenService,
			BackChannelLogoutHttpClient httpClient,
			BackChannelLogoutProperties properties,
			RealmService realmService,
			AuditLogService auditLogService,
			WardenPublicUrl publicUrl,
			PlatformTransactionManager transactionManager,
			ObjectProvider<MeterRegistry> meterRegistryProvider
	) {
		this(
				deliveryRepository,
				tokenService,
				httpClient,
				properties,
				realmService,
				auditLogService,
				publicUrl,
				transactionManager,
				Clock.systemUTC(),
				meterRegistryProvider != null ? meterRegistryProvider.getIfAvailable() : null
		);
	}

	BackChannelLogoutService(
			BackChannelLogoutDeliveryRepository deliveryRepository,
			BackChannelLogoutTokenService tokenService,
			BackChannelLogoutHttpClient httpClient,
			BackChannelLogoutProperties properties,
			RealmService realmService,
			AuditLogService auditLogService,
			WardenPublicUrl publicUrl,
			PlatformTransactionManager transactionManager,
			Clock clock
	) {
		this(
				deliveryRepository,
				tokenService,
				httpClient,
				properties,
				realmService,
				auditLogService,
				publicUrl,
				transactionManager,
				clock,
				null
		);
	}

	BackChannelLogoutService(
			BackChannelLogoutDeliveryRepository deliveryRepository,
			BackChannelLogoutTokenService tokenService,
			BackChannelLogoutHttpClient httpClient,
			BackChannelLogoutProperties properties,
			RealmService realmService,
			AuditLogService auditLogService,
			WardenPublicUrl publicUrl,
			PlatformTransactionManager transactionManager,
			Clock clock,
			@Nullable MeterRegistry meterRegistry
	) {
		this.deliveryRepository = deliveryRepository;
		this.tokenService = tokenService;
		this.httpClient = httpClient;
		this.properties = properties;
		this.realmService = realmService;
		this.auditLogService = auditLogService;
		this.publicUrl = publicUrl;
		this.transactionTemplate = new TransactionTemplate(transactionManager);
		this.clock = clock;
		if (meterRegistry != null) {
			this.succeededDeliveryTimer = registerDeliveryTimer(meterRegistry, OUTCOME_SUCCEEDED);
			this.retryDeliveryTimer = registerDeliveryTimer(meterRegistry, OUTCOME_RETRY);
			this.deadDeliveryTimer = registerDeliveryTimer(meterRegistry, OUTCOME_DEAD);
			Gauge.builder(METRIC_DUE_COUNT, this.cachedDueCount, AtomicLong::doubleValue)
					.description("Cached count of due outbox deliveries waiting to be processed")
					.tag("queue", QUEUE_TAG_VALUE)
					.register(meterRegistry);
			Gauge.builder(METRIC_OLDEST_AGE_SECONDS, this.cachedOldestAgeMillis, millis -> millis.get() / 1000.0)
					.description("Cached age in seconds of the oldest due outbox delivery (0 when empty)")
					.tag("queue", QUEUE_TAG_VALUE)
					.register(meterRegistry);
		}
		else {
			this.succeededDeliveryTimer = null;
			this.retryDeliveryTimer = null;
			this.deadDeliveryTimer = null;
		}
	}

	private static Timer registerDeliveryTimer(MeterRegistry meterRegistry, String outcome) {
		return Timer.builder(METRIC_DELIVERY_DURATION)
				.description("Duration of outbox delivery attempts")
				.tag("queue", QUEUE_TAG_VALUE)
				.tag("outcome", outcome)
				.register(meterRegistry);
	}

	/**
	 * Enqueues back-channel logout notifications for all enabled OIDC RPs bound to a single
	 * revoked session. Must be called inside the session-revocation transaction.
	 */
	public int enqueueForSession(UUID realmId, UUID userId, @Nullable String username, @Nullable String oidcSid) {
		if (!this.properties.isEnabled() || realmId == null || !StringUtils.hasText(oidcSid)) {
			return 0;
		}
		List<LogoutTarget> targets = this.deliveryRepository.findSessionTargets(realmId, oidcSid);
		if (targets.isEmpty()) {
			return 0;
		}
		Optional<Realm> realmOpt = this.realmService.findById(realmId);
		if (realmOpt.isEmpty()) {
			return 0;
		}
		Realm realm = realmOpt.get();
		Instant enqueueTime = now();
		Set<String> deduplicationKeys = new LinkedHashSet<>();
		int enqueued = 0;

		for (LogoutTarget target : targets) {
			String key = target.registeredClientId() + "|" + oidcSid;
			if (!deduplicationKeys.add(key)) {
				continue;
			}
			String subject = resolveSubject(realm, userId, username, target.subject());
			if (!StringUtils.hasText(subject)) {
				continue;
			}
			String issuer = resolveIssuer(realm, target.issuer());
			insertDelivery(realmId, target.registeredClientId(), target.clientId(), userId, oidcSid, issuer,
					target.targetUri(), subject, enqueueTime);
			enqueued++;
		}
		return enqueued;
	}

	/**
	 * Enqueues back-channel logout notifications for all enabled OIDC RPs bound to a set of
	 * revoked sessions (e.g., revoking all other user sessions).
	 */
	public int enqueueForSessions(
			UUID realmId,
			UUID userId,
			@Nullable String username,
			@Nullable Collection<String> oidcSids
	) {
		if (!this.properties.isEnabled() || realmId == null || oidcSids == null || oidcSids.isEmpty()) {
			return 0;
		}
		List<String> validSids = oidcSids.stream()
				.filter(StringUtils::hasText)
				.distinct()
				.toList();
		if (validSids.isEmpty()) {
			return 0;
		}
		List<LogoutTarget> targets = this.deliveryRepository.findMultiSessionTargets(realmId, validSids);
		if (targets.isEmpty()) {
			return 0;
		}
		Optional<Realm> realmOpt = this.realmService.findById(realmId);
		if (realmOpt.isEmpty()) {
			return 0;
		}
		Realm realm = realmOpt.get();
		Instant enqueueTime = now();
		Set<String> deduplicationKeys = new LinkedHashSet<>();
		int enqueued = 0;

		for (LogoutTarget target : targets) {
			if (!StringUtils.hasText(target.oidcSid())) {
				continue;
			}
			String key = target.registeredClientId() + "|" + target.oidcSid();
			if (!deduplicationKeys.add(key)) {
				continue;
			}
			String subject = resolveSubject(realm, userId, username, target.subject());
			if (!StringUtils.hasText(subject)) {
				continue;
			}
			String issuer = resolveIssuer(realm, target.issuer());
			insertDelivery(realmId, target.registeredClientId(), target.clientId(), userId, target.oidcSid(), issuer,
					target.targetUri(), subject, enqueueTime);
			enqueued++;
		}
		return enqueued;
	}

	/**
	 * Enqueues back-channel logout notifications for a user-wide revocation (revoke all sessions).
	 * Must be called BEFORE {@code oauth2_authorizations} rows for the user are deleted.
	 *
	 * <p>Clients with {@code backchannel_logout_session_required=true} receive one deduplicated
	 * delivery per distinct session {@code sid}; clients with {@code backchannel_logout_session_required=false}
	 * receive a single {@code sub}-only delivery covering all sessions for that user.
	 */
	public int enqueueForUser(
			UUID realmId,
			UUID userId,
			String username,
			@Nullable Collection<String> revokedOidcSids
	) {
		if (!this.properties.isEnabled() || realmId == null || !StringUtils.hasText(username)) {
			return 0;
		}
		List<LogoutTarget> targets = this.deliveryRepository.findUserTargets(realmId, username);
		if (targets.isEmpty()) {
			return 0;
		}
		Optional<Realm> realmOpt = this.realmService.findById(realmId);
		if (realmOpt.isEmpty()) {
			return 0;
		}
		Realm realm = realmOpt.get();
		Instant enqueueTime = now();

		Map<UUID, List<LogoutTarget>> targetsByClient = new LinkedHashMap<>();
		for (LogoutTarget target : targets) {
			targetsByClient.computeIfAbsent(target.registeredClientId(), ignored -> new ArrayList<>()).add(target);
		}

		List<String> fallbackSids = revokedOidcSids == null
				? List.of()
				: revokedOidcSids.stream().filter(StringUtils::hasText).distinct().toList();

		Set<String> deduplicationKeys = new LinkedHashSet<>();
		int enqueued = 0;

		for (List<LogoutTarget> clientTargets : targetsByClient.values()) {
			LogoutTarget representative = clientTargets.getFirst();
			String subject = resolveSubject(realm, userId, username, findFirstNonBlankSubject(clientTargets));
			if (!StringUtils.hasText(subject)) {
				continue;
			}
			String defaultIssuer = resolveIssuer(realm, findFirstNonBlankIssuer(clientTargets));

			if (representative.sessionRequired()) {
				Map<String, LogoutTarget> bySid = new LinkedHashMap<>();
				for (LogoutTarget row : clientTargets) {
					if (StringUtils.hasText(row.oidcSid())) {
						bySid.putIfAbsent(row.oidcSid(), row);
					}
				}
				if (!bySid.isEmpty()) {
					for (Map.Entry<String, LogoutTarget> entry : bySid.entrySet()) {
						String sid = entry.getKey();
						LogoutTarget row = entry.getValue();
						String key = representative.registeredClientId() + "|" + sid;
						if (!deduplicationKeys.add(key)) {
							continue;
						}
						String rowSubject = resolveSubject(realm, userId, username, row.subject());
						String rowIssuer = resolveIssuer(realm, row.issuer() != null ? row.issuer() : defaultIssuer);
						insertDelivery(realmId, representative.registeredClientId(), representative.clientId(),
								userId, sid, rowIssuer, representative.targetUri(), rowSubject, enqueueTime);
						enqueued++;
					}
				}
				else {
					for (String sid : fallbackSids) {
						String key = representative.registeredClientId() + "|" + sid;
						if (!deduplicationKeys.add(key)) {
							continue;
						}
						insertDelivery(realmId, representative.registeredClientId(), representative.clientId(),
								userId, sid, defaultIssuer, representative.targetUri(), subject, enqueueTime);
						enqueued++;
					}
				}
			}
			else {
				String key = representative.registeredClientId() + "|";
				if (deduplicationKeys.add(key)) {
					insertDelivery(realmId, representative.registeredClientId(), representative.clientId(),
							userId, null, defaultIssuer, representative.targetUri(), subject, enqueueTime);
					enqueued++;
				}
			}
		}
		return enqueued;
	}

	public int processDueBatch() {
		Instant current = now();
		Instant leaseUntil = current.plus(CLAIM_LEASE_DURATION);
		List<BackChannelLogoutDelivery> claimed = this.transactionTemplate.execute(status ->
				this.deliveryRepository.claimDueDeliveries(current, leaseUntil, this.properties.getBatchSize()));
		if (claimed == null || claimed.isEmpty()) {
			return 0;
		}

		Map<UUID, Realm> realmsById = preloadRealms(claimed);
		if (claimed.size() == 1) {
			BackChannelLogoutDelivery delivery = claimed.getFirst();
			deliverSingle(delivery, realmsById.get(delivery.realmId()));
			return 1;
		}

		Semaphore permits = new Semaphore(this.properties.getMaxConcurrency());
		try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
			for (BackChannelLogoutDelivery delivery : claimed) {
				Realm realm = realmsById.get(delivery.realmId());
				executor.submit(() -> {
					try {
						permits.acquire();
					}
					catch (InterruptedException ex) {
						Thread.currentThread().interrupt();
						return;
					}
					try {
						deliverSingle(delivery, realm);
					}
					catch (RuntimeException ex) {
						log.warn("Unexpected back-channel logout delivery error for delivery {}: {}",
								delivery.id(), ex.getMessage());
					}
					finally {
						permits.release();
					}
				});
			}
		}
		return claimed.size();
	}

	public List<BackChannelLogoutDelivery> findRecentByRealm(UUID realmId, int limit) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		int safeLimit = Math.clamp(limit <= 0 ? 50 : limit, 1, 200);
		return this.deliveryRepository.findRecentByRealmId(realmId, safeLimit);
	}

	public Optional<BackChannelLogoutDelivery> findByRealmAndId(UUID realmId, UUID deliveryId) {
		if (realmId == null || deliveryId == null) {
			return Optional.empty();
		}
		return this.deliveryRepository.findByRealmIdAndId(realmId, deliveryId);
	}

	public static Duration computeBackoff(int failedAttemptNumber) {
		int index = Math.clamp(failedAttemptNumber - 1, 0, BACKOFF_SCHEDULE.length - 1);
		return BACKOFF_SCHEDULE[index];
	}

	private void insertDelivery(
			UUID realmId,
			UUID registeredClientId,
			String clientId,
			@Nullable UUID userId,
			@Nullable String oidcSid,
			String issuer,
			String targetUri,
			String subject,
			Instant enqueueTime
	) {
		String initialJti = UUID.randomUUID().toString();
		BackChannelLogoutDelivery delivery = new BackChannelLogoutDelivery(
				UUID.randomUUID(),
				realmId,
				registeredClientId,
				clientId,
				userId,
				oidcSid,
				issuer,
				targetUri,
				initialJti,
				subject,
				BackChannelLogoutDeliveryStatus.PENDING,
				0,
				this.properties.getMaxAttempts(),
				enqueueTime,
				null,
				null,
				enqueueTime,
				null
		);
		this.deliveryRepository.insert(delivery);
		recordAuditQuietly(
				realmId,
				userId,
				AuditAction.BACKCHANNEL_LOGOUT_ENQUEUED,
				registeredClientId.toString(),
				"clientId=" + clientId + ", hasSid=" + StringUtils.hasText(oidcSid) + ", deliveryId=" + delivery.id()
		);
	}

	public void refreshBacklogMetricsIfDue() {
		Instant current = now();
		Instant previous = this.lastBacklogProbeAt.get();
		if (previous != null && Duration.between(previous, current).compareTo(BACKLOG_PROBE_INTERVAL) < 0) {
			return;
		}
		if (this.lastBacklogProbeAt.compareAndSet(previous, current)) {
			refreshBacklogMetrics(current);
		}
	}

	public void refreshBacklogMetrics() {
		Instant current = now();
		this.lastBacklogProbeAt.set(current);
		refreshBacklogMetrics(current);
	}

	private void refreshBacklogMetrics(Instant current) {
		try {
			OutboxBacklogSnapshot snapshot = this.deliveryRepository.findDueBacklog(current);
			if (snapshot == null) {
				return;
			}
			long dueCount = Math.max(0L, snapshot.dueCount());
			this.cachedDueCount.set(dueCount);
			if (dueCount == 0L || snapshot.oldestCreatedAt() == null) {
				this.cachedOldestAgeMillis.set(0L);
			}
			else {
				long ageMillis = Math.max(0L, Duration.between(snapshot.oldestCreatedAt(), current).toMillis());
				this.cachedOldestAgeMillis.set(ageMillis);
			}
		}
		catch (RuntimeException ex) {
			log.debug("Failed to refresh back-channel logout outbox backlog metrics: {}", ex.getMessage());
		}
	}

	private void deliverSingle(BackChannelLogoutDelivery delivery, @Nullable Realm preloadedRealm) {
		long startNanos = System.nanoTime();
		String outcome = null;
		try {
			Instant attemptTime = now();
			int attemptNumber = Math.max(1, delivery.attemptCount());

			Realm realm = preloadedRealm != null
					? preloadedRealm
					: this.realmService.findById(delivery.realmId()).orElse(null);
			if (realm == null || !realm.enabled()) {
				if (markTerminalFailure(delivery, attemptNumber, delivery.logoutTokenJti(), null,
						"Realm is disabled or no longer exists")) {
					outcome = OUTCOME_DEAD;
				}
				return;
			}

			BackChannelLogoutTokenService.SignedLogoutToken signedToken;
			try {
				signedToken = this.tokenService.createLogoutToken(
						realm,
						delivery.issuer(),
						delivery.clientId(),
						delivery.subject(),
						delivery.oidcSid()
				);
			}
			catch (RuntimeException ex) {
				log.warn("Failed to sign back-channel logout token for client {} in realm {}: {}",
						delivery.clientId(), delivery.realmId(), ex.getMessage());
				outcome = handleRetryableFailure(delivery, attemptNumber, delivery.logoutTokenJti(), attemptTime, null,
						"Failed to sign logout_token");
				return;
			}

			BackChannelLogoutHttpClient.DeliveryHttpResult result =
					this.httpClient.send(delivery.targetUri(), signedToken.tokenValue());

			switch (result.outcome()) {
				case DELIVERED -> {
					int statusCode = result.httpStatus() != null ? result.httpStatus() : 200;
					Boolean transitioned = this.transactionTemplate.execute(status ->
							this.deliveryRepository.markDelivered(
									delivery.realmId(), delivery.id(), attemptNumber, signedToken.jti(), statusCode, attemptTime));
					if (Boolean.TRUE.equals(transitioned)) {
						recordAuditQuietly(
								delivery.realmId(),
								delivery.userId(),
								AuditAction.BACKCHANNEL_LOGOUT_DELIVERED,
								delivery.registeredClientId().toString(),
								"clientId=" + delivery.clientId() + ", httpStatus=" + statusCode
										+ ", attempts=" + attemptNumber + ", jti=" + signedToken.jti()
						);
						outcome = OUTCOME_SUCCEEDED;
					}
					else {
						logLostLease(delivery, attemptNumber, BackChannelLogoutDeliveryStatus.DELIVERED.name());
					}
				}
				case PERMANENT_FAILURE -> {
					if (markTerminalFailure(
							delivery, attemptNumber, signedToken.jti(), result.httpStatus(), result.errorMessage())) {
						outcome = OUTCOME_DEAD;
					}
				}
				case RETRYABLE_FAILURE -> outcome = handleRetryableFailure(
						delivery, attemptNumber, signedToken.jti(), attemptTime,
						result.httpStatus(), result.errorMessage());
			}
		}
		finally {
			if (outcome != null) {
				recordDeliveryDuration(outcome, Math.max(0L, System.nanoTime() - startNanos));
			}
		}
	}

	private @Nullable String handleRetryableFailure(
			BackChannelLogoutDelivery delivery,
			int attemptNumber,
			String jti,
			Instant attemptTime,
			@Nullable Integer httpStatus,
			@Nullable String errorMessage
	) {
		if (attemptNumber >= delivery.maxAttempts()) {
			return markTerminalFailure(delivery, attemptNumber, jti, httpStatus, errorMessage)
					? OUTCOME_DEAD
					: null;
		}
		Instant nextAttemptAt = attemptTime.plus(computeBackoff(attemptNumber));
		Boolean transitioned = this.transactionTemplate.execute(status ->
				this.deliveryRepository.markRetryScheduled(
						delivery.realmId(), delivery.id(), attemptNumber, jti, nextAttemptAt, httpStatus, errorMessage));
		if (!Boolean.TRUE.equals(transitioned)) {
			logLostLease(delivery, attemptNumber, BackChannelLogoutDeliveryStatus.PENDING.name());
			return null;
		}
		return OUTCOME_RETRY;
	}

	private void recordDeliveryDuration(String outcome, long durationNanos) {
		Timer timer = switch (outcome) {
			case OUTCOME_SUCCEEDED -> this.succeededDeliveryTimer;
			case OUTCOME_RETRY -> this.retryDeliveryTimer;
			case OUTCOME_DEAD -> this.deadDeliveryTimer;
			default -> null;
		};
		if (timer != null) {
			timer.record(durationNanos, TimeUnit.NANOSECONDS);
		}
	}

	private boolean markTerminalFailure(
			BackChannelLogoutDelivery delivery,
			int attemptNumber,
			String jti,
			@Nullable Integer httpStatus,
			@Nullable String errorMessage
	) {
		Boolean transitioned = this.transactionTemplate.execute(status ->
				this.deliveryRepository.markFailed(
						delivery.realmId(), delivery.id(), attemptNumber, jti, httpStatus, errorMessage));
		if (!Boolean.TRUE.equals(transitioned)) {
			logLostLease(delivery, attemptNumber, BackChannelLogoutDeliveryStatus.FAILED.name());
			return false;
		}
		recordAuditQuietly(
				delivery.realmId(),
				delivery.userId(),
				AuditAction.BACKCHANNEL_LOGOUT_FAILED,
				delivery.registeredClientId().toString(),
				"clientId=" + delivery.clientId()
						+ (httpStatus != null ? ", httpStatus=" + httpStatus : "")
						+ ", attempts=" + attemptNumber
						+ ", jti=" + jti
		);
		return true;
	}

	private static void logLostLease(BackChannelLogoutDelivery delivery, int attemptNumber, String targetStatus) {
		log.warn(
				"Lost outbox lease for back-channel logout delivery {} in realm {} (attempt={}, targetStatus={}); ignoring stale outcome",
				delivery.id(),
				delivery.realmId(),
				attemptNumber,
				targetStatus
		);
	}

	private Map<UUID, Realm> preloadRealms(List<BackChannelLogoutDelivery> claimed) {
		Map<UUID, Realm> byId = new HashMap<>();
		for (BackChannelLogoutDelivery delivery : claimed) {
			byId.computeIfAbsent(delivery.realmId(), id -> this.realmService.findById(id).orElse(null));
		}
		return byId;
	}

	private String resolveIssuer(Realm realm, @Nullable String capturedIssuer) {
		if (StringUtils.hasText(capturedIssuer)) {
			return capturedIssuer.trim();
		}
		return this.publicUrl.baseUrl() + "/realms/" + realm.name();
	}

	private static @Nullable String resolveSubject(
			Realm realm,
			@Nullable UUID userId,
			@Nullable String username,
			@Nullable String capturedSubject
	) {
		if (StringUtils.hasText(capturedSubject)) {
			return capturedSubject.trim();
		}
		if (realm.subFormat() == SubFormat.UUID && userId != null) {
			return userId.toString();
		}
		if (StringUtils.hasText(username)) {
			return username.trim();
		}
		return userId != null ? userId.toString() : null;
	}

	private static @Nullable String findFirstNonBlankSubject(List<LogoutTarget> targets) {
		for (LogoutTarget target : targets) {
			if (StringUtils.hasText(target.subject())) {
				return target.subject();
			}
		}
		return null;
	}

	private static @Nullable String findFirstNonBlankIssuer(List<LogoutTarget> targets) {
		for (LogoutTarget target : targets) {
			if (StringUtils.hasText(target.issuer())) {
				return target.issuer();
			}
		}
		return null;
	}

	private void recordAuditQuietly(
			UUID realmId,
			@Nullable UUID userId,
			AuditAction action,
			String targetId,
			String details
	) {
		if (this.auditLogService == null) {
			return;
		}
		try {
			this.auditLogService.record(realmId, userId, "system", action, "CLIENT", targetId, null, null, details);
		}
		catch (RuntimeException ex) {
			log.debug("Could not record audit action {} for realm {}: {}", action, realmId, ex.getMessage());
		}
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

}
