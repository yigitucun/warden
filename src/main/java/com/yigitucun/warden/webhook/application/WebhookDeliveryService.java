package com.yigitucun.warden.webhook.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.HashSet;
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

import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import com.yigitucun.warden.webhook.domain.WebhookDelivery;
import com.yigitucun.warden.webhook.domain.WebhookDeliveryStatus;
import com.yigitucun.warden.webhook.domain.WebhookEventCatalog;
import com.yigitucun.warden.webhook.infrastructure.RealmWebhookRepository;
import com.yigitucun.warden.webhook.infrastructure.WebhookDeliveryRepository;
import com.yigitucun.warden.webhook.infrastructure.WebhookDeliveryRepository.OutboxBacklogSnapshot;
import com.yigitucun.warden.webhook.infrastructure.WebhookHttpClient;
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
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

@Service
public class WebhookDeliveryService {

	public static final String METRIC_DELIVERY_DURATION = "warden.outbox.delivery.duration";
	public static final String METRIC_DUE_COUNT = "warden.outbox.due.count";
	public static final String METRIC_OLDEST_AGE_SECONDS = "warden.outbox.oldest.age.seconds";
	public static final String QUEUE_TAG_VALUE = "webhook";
	static final String OUTCOME_SUCCEEDED = "succeeded";
	static final String OUTCOME_RETRY = "retry";
	static final String OUTCOME_DEAD = "dead";

	private static final Logger log = LoggerFactory.getLogger(WebhookDeliveryService.class);
	private static final Duration CLAIM_LEASE_DURATION = Duration.ofMinutes(2);
	private static final Duration BACKLOG_PROBE_INTERVAL = Duration.ofSeconds(10);
	private static final Duration[] BACKOFF_SCHEDULE = new Duration[] {
			Duration.ofSeconds(30),
			Duration.ofMinutes(2),
			Duration.ofMinutes(10),
			Duration.ofHours(1)
	};

	private final RealmWebhookRepository webhookRepository;
	private final RealmWebhookCache realmWebhookCache;
	private final WebhookDeliveryRepository deliveryRepository;
	private final KeyEncryptionService keyEncryptionService;
	private final RealmService realmService;
	private final WebhookHttpClient httpClient;
	private final WebhookProperties properties;
	private final TransactionTemplate transactionTemplate;
	private final JsonMapper jsonMapper;
	private final Clock clock;
	private final @Nullable Timer succeededDeliveryTimer;
	private final @Nullable Timer retryDeliveryTimer;
	private final @Nullable Timer deadDeliveryTimer;
	private final AtomicLong cachedDueCount = new AtomicLong(0L);
	private final AtomicLong cachedOldestAgeMillis = new AtomicLong(0L);
	private final AtomicReference<@Nullable Instant> lastBacklogProbeAt = new AtomicReference<>();

	@Autowired
	public WebhookDeliveryService(
			RealmWebhookRepository webhookRepository,
			RealmWebhookCache realmWebhookCache,
			WebhookDeliveryRepository deliveryRepository,
			KeyEncryptionService keyEncryptionService,
			RealmService realmService,
			WebhookHttpClient httpClient,
			WebhookProperties properties,
			PlatformTransactionManager transactionManager,
			JsonMapper jsonMapper,
			ObjectProvider<MeterRegistry> meterRegistryProvider
	) {
		this(
				webhookRepository,
				realmWebhookCache,
				deliveryRepository,
				keyEncryptionService,
				realmService,
				httpClient,
				properties,
				transactionManager,
				jsonMapper,
				Clock.systemUTC(),
				meterRegistryProvider != null ? meterRegistryProvider.getIfAvailable() : null
		);
	}

	WebhookDeliveryService(
			RealmWebhookRepository webhookRepository,
			WebhookDeliveryRepository deliveryRepository,
			KeyEncryptionService keyEncryptionService,
			RealmService realmService,
			WebhookHttpClient httpClient,
			WebhookProperties properties,
			PlatformTransactionManager transactionManager,
			JsonMapper jsonMapper,
			Clock clock
	) {
		this(
				webhookRepository,
				null,
				deliveryRepository,
				keyEncryptionService,
				realmService,
				httpClient,
				properties,
				transactionManager,
				jsonMapper,
				clock,
				null
		);
	}

	WebhookDeliveryService(
			RealmWebhookRepository webhookRepository,
			RealmWebhookCache realmWebhookCache,
			WebhookDeliveryRepository deliveryRepository,
			KeyEncryptionService keyEncryptionService,
			RealmService realmService,
			WebhookHttpClient httpClient,
			WebhookProperties properties,
			PlatformTransactionManager transactionManager,
			JsonMapper jsonMapper,
			Clock clock
	) {
		this(
				webhookRepository,
				realmWebhookCache,
				deliveryRepository,
				keyEncryptionService,
				realmService,
				httpClient,
				properties,
				transactionManager,
				jsonMapper,
				clock,
				null
		);
	}

	WebhookDeliveryService(
			RealmWebhookRepository webhookRepository,
			RealmWebhookCache realmWebhookCache,
			WebhookDeliveryRepository deliveryRepository,
			KeyEncryptionService keyEncryptionService,
			RealmService realmService,
			WebhookHttpClient httpClient,
			WebhookProperties properties,
			PlatformTransactionManager transactionManager,
			JsonMapper jsonMapper,
			Clock clock,
			@Nullable MeterRegistry meterRegistry
	) {
		this.webhookRepository = webhookRepository;
		this.realmWebhookCache = realmWebhookCache;
		this.deliveryRepository = deliveryRepository;
		this.keyEncryptionService = keyEncryptionService;
		this.realmService = realmService;
		this.httpClient = httpClient;
		this.properties = properties;
		this.transactionTemplate = new TransactionTemplate(transactionManager);
		this.jsonMapper = jsonMapper;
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
	 * Enqueues matching webhook delivery rows inside the caller's active database transaction.
	 * If the caller's transaction rolls back, these rows are rolled back atomically.
	 */
	public void enqueueForAuditLog(AuditLog auditLog) {
		if (!this.properties.isEnabled() || auditLog == null || auditLog.realmId() == null) {
			return;
		}
		if (!WebhookEventCatalog.isOutboundAllowed(auditLog.action())) {
			return;
		}
		List<RealmWebhook> enabledWebhooks = this.realmWebhookCache != null
				? this.realmWebhookCache.findEnabledByRealm(auditLog.realmId())
				: this.webhookRepository.findEnabledByRealmId(auditLog.realmId());
		if (enabledWebhooks.isEmpty()) {
			return;
		}

		List<RealmWebhook> matching = enabledWebhooks.stream()
				.filter(webhook -> webhook.subscribesTo(auditLog.action()))
				.toList();
		if (matching.isEmpty()) {
			return;
		}

		String realmName = resolveRealmName(auditLog.realmId());
		UUID eventId = auditLog.id() != null ? auditLog.id() : UUID.randomUUID();
		Instant occurredAt = auditLog.createdAt() != null ? auditLog.createdAt() : now();
		String payloadJson = buildAuditPayloadJson(eventId, auditLog, realmName, occurredAt);
		Instant enqueueTime = now();

		for (RealmWebhook webhook : matching) {
			WebhookDelivery delivery = new WebhookDelivery(
					UUID.randomUUID(),
					webhook.id(),
					auditLog.realmId(),
					eventId,
					auditLog.action(),
					payloadJson,
					WebhookDeliveryStatus.PENDING,
					0,
					enqueueTime,
					null,
					null,
					null,
					enqueueTime
			);
			this.deliveryRepository.insert(delivery);
		}
	}

	public WebhookDelivery enqueueAndDeliverPing(UUID realmId, UUID webhookId, String actorUsername) {
		RealmWebhook webhook = this.webhookRepository.findByRealmIdAndId(realmId, webhookId)
				.orElseThrow(() -> new WebhookNotFoundException("Webhook not found: " + webhookId));
		String realmName = resolveRealmName(realmId);
		Instant timestamp = now();
		UUID eventId = UUID.randomUUID();
		String payloadJson = buildPingPayloadJson(eventId, realmId, realmName, webhook.id(), actorUsername, timestamp);

		WebhookDelivery inserted = this.transactionTemplate.execute(status -> {
			WebhookDelivery delivery = new WebhookDelivery(
					UUID.randomUUID(),
					webhook.id(),
					realmId,
					eventId,
					WebhookEventCatalog.PING_EVENT_TYPE,
					payloadJson,
					WebhookDeliveryStatus.PENDING,
					1,
					timestamp.plus(CLAIM_LEASE_DURATION),
					null,
					null,
					null,
					timestamp
			);
			return this.deliveryRepository.insert(delivery);
		});

		deliverSingle(inserted, Optional.of(webhook));
		return this.deliveryRepository.findByRealmIdAndId(realmId, inserted.id()).orElse(inserted);
	}

	public int processDueBatch() {
		Instant current = now();
		Instant leaseUntil = current.plus(CLAIM_LEASE_DURATION);
		List<WebhookDelivery> claimed = this.transactionTemplate.execute(status ->
				this.deliveryRepository.claimDueDeliveries(
						current,
						leaseUntil,
						this.properties.getMaxAttempts(),
						this.properties.getBatchSize()
				));
		if (claimed == null || claimed.isEmpty()) {
			return 0;
		}
		Map<UUID, RealmWebhook> webhooksById = preloadWebhooks(claimed);
		if (claimed.size() == 1) {
			WebhookDelivery delivery = claimed.getFirst();
			deliverSinglePreloaded(delivery, resolvePreloadedWebhook(webhooksById, delivery));
			return 1;
		}

		Semaphore concurrencyPermits = new Semaphore(this.properties.getMaxConcurrency());
		try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
			for (WebhookDelivery delivery : claimed) {
				Optional<RealmWebhook> matched = resolvePreloadedWebhook(webhooksById, delivery);
				executor.submit(() -> {
					try {
						concurrencyPermits.acquire();
					}
					catch (InterruptedException ex) {
						Thread.currentThread().interrupt();
						return;
					}
					try {
						deliverSinglePreloaded(delivery, matched);
					}
					catch (RuntimeException ex) {
						log.warn("Unexpected webhook delivery error for delivery {}: {}", delivery.id(), ex.getMessage());
					}
					finally {
						concurrencyPermits.release();
					}
				});
			}
		}
		return claimed.size();
	}

	private Map<UUID, RealmWebhook> preloadWebhooks(List<WebhookDelivery> claimed) {
		Set<UUID> webhookIds = new HashSet<>(claimed.size());
		for (WebhookDelivery delivery : claimed) {
			if (delivery.webhookId() != null) {
				webhookIds.add(delivery.webhookId());
			}
		}
		if (webhookIds.isEmpty()) {
			return Map.of();
		}
		List<RealmWebhook> loaded = this.webhookRepository.findByIds(webhookIds);
		Map<UUID, RealmWebhook> byId = new HashMap<>(loaded.size());
		for (RealmWebhook webhook : loaded) {
			byId.put(webhook.id(), webhook);
		}
		return byId;
	}

	private static Optional<RealmWebhook> resolvePreloadedWebhook(
			Map<UUID, RealmWebhook> webhooksById,
			WebhookDelivery delivery
	) {
		RealmWebhook webhook = webhooksById.get(delivery.webhookId());
		if (webhook == null || !webhook.realmId().equals(delivery.realmId())) {
			return Optional.empty();
		}
		return Optional.of(webhook);
	}

	void deliverSingle(WebhookDelivery delivery, Optional<RealmWebhook> preloadedWebhook) {
		Optional<RealmWebhook> webhookOpt = preloadedWebhook.isPresent()
				? preloadedWebhook
				: this.webhookRepository.findByRealmIdAndId(delivery.realmId(), delivery.webhookId());
		deliverSinglePreloaded(delivery, webhookOpt);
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
			log.debug("Failed to refresh webhook outbox backlog metrics: {}", ex.getMessage());
		}
	}

	private void deliverSinglePreloaded(WebhookDelivery delivery, Optional<RealmWebhook> webhookOpt) {
		long startNanos = System.nanoTime();
		String outcome = null;
		try {
			Instant attemptTime = now();
			int attemptNumber = Math.max(1, delivery.attemptCount());

			if (webhookOpt.isEmpty() || (!webhookOpt.get().enabled() && !WebhookEventCatalog.PING_EVENT_TYPE.equals(delivery.eventType()))) {
				Boolean transitioned = this.transactionTemplate.execute(status -> this.deliveryRepository.markFailedOrDead(
						delivery.realmId(),
						delivery.id(),
						WebhookDeliveryStatus.DEAD,
						attemptNumber,
						attemptTime,
						null,
						"Webhook is disabled or no longer exists"
				));
				if (Boolean.TRUE.equals(transitioned)) {
					outcome = OUTCOME_DEAD;
				}
				else {
					logLostLease(delivery, attemptNumber, WebhookDeliveryStatus.DEAD.name());
				}
				return;
			}

			RealmWebhook webhook = webhookOpt.get();
			String decryptedSecret;
			try {
				decryptedSecret = this.keyEncryptionService.decrypt(
						webhook.secretEncrypted(),
						EncryptionContext.webhookSecret(webhook.realmId(), webhook.id())
				);
			}
			catch (RuntimeException ex) {
				log.error("Failed to decrypt signing secret for webhook {} in realm {}", webhook.id(), webhook.realmId());
				outcome = recordFailure(delivery, attemptNumber, attemptTime, null, "Failed to decrypt webhook signing secret");
				return;
			}

			long epochSeconds = attemptTime.getEpochSecond();
			String signatureHeader = WebhookSigner.computeSignatureHeader(decryptedSecret, epochSeconds, delivery.payload());

			WebhookHttpClient.DeliveryHttpResult result = this.httpClient.send(
					webhook.targetUrl(),
					delivery.eventType(),
					delivery.id(),
					signatureHeader,
					delivery.payload()
			);

			if (result.succeeded()) {
				Boolean transitioned = this.transactionTemplate.execute(status -> this.deliveryRepository.markSucceeded(
						delivery.realmId(),
						delivery.id(),
						attemptNumber,
						result.httpStatus(),
						attemptTime
				));
				if (Boolean.TRUE.equals(transitioned)) {
					outcome = OUTCOME_SUCCEEDED;
				}
				else {
					logLostLease(delivery, attemptNumber, WebhookDeliveryStatus.SUCCEEDED.name());
				}
			}
			else {
				outcome = recordFailure(delivery, attemptNumber, attemptTime, result.httpStatus(), result.errorMessage());
			}
		}
		finally {
			if (outcome != null) {
				recordDeliveryDuration(outcome, Math.max(0L, System.nanoTime() - startNanos));
			}
		}
	}

	private @Nullable String recordFailure(
			WebhookDelivery delivery,
			int attemptNumber,
			Instant attemptTime,
			Integer httpStatus,
			String errorMessage
	) {
		int maxAttempts = this.properties.getMaxAttempts();
		if (attemptNumber >= maxAttempts) {
			Boolean transitioned = this.transactionTemplate.execute(status -> this.deliveryRepository.markFailedOrDead(
					delivery.realmId(),
					delivery.id(),
					WebhookDeliveryStatus.DEAD,
					attemptNumber,
					attemptTime,
					httpStatus,
					errorMessage
			));
			if (!Boolean.TRUE.equals(transitioned)) {
				logLostLease(delivery, attemptNumber, WebhookDeliveryStatus.DEAD.name());
				return null;
			}
			return OUTCOME_DEAD;
		}
		else {
			Duration delay = computeBackoff(attemptNumber);
			Instant nextAttemptAt = attemptTime.plus(delay);
			Boolean transitioned = this.transactionTemplate.execute(status -> this.deliveryRepository.markFailedOrDead(
					delivery.realmId(),
					delivery.id(),
					WebhookDeliveryStatus.FAILED,
					attemptNumber,
					nextAttemptAt,
					httpStatus,
					errorMessage
			));
			if (!Boolean.TRUE.equals(transitioned)) {
				logLostLease(delivery, attemptNumber, WebhookDeliveryStatus.FAILED.name());
				return null;
			}
			return OUTCOME_RETRY;
		}
	}

	private static void logLostLease(WebhookDelivery delivery, int attemptNumber, String targetStatus) {
		log.warn(
				"Lost outbox lease for webhook delivery {} in realm {} (attempt={}, targetStatus={}); ignoring stale outcome",
				delivery.id(),
				delivery.realmId(),
				attemptNumber,
				targetStatus
		);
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

	public static Duration computeBackoff(int failedAttemptNumber) {
		int index = Math.clamp(failedAttemptNumber - 1, 0, BACKOFF_SCHEDULE.length - 1);
		return BACKOFF_SCHEDULE[index];
	}

	private String resolveRealmName(UUID realmId) {
		return this.realmService.findById(realmId)
				.map(Realm::name)
				.orElse(realmId.toString());
	}

	private String buildAuditPayloadJson(UUID eventId, AuditLog auditLog, String realmName, Instant occurredAt) {
		ObjectNode root = this.jsonMapper.createObjectNode();
		root.put("eventId", eventId.toString());
		root.put("type", auditLog.action());
		root.put("realm", realmName);
		root.put("realmId", auditLog.realmId().toString());
		root.put("occurredAt", occurredAt.toString());

		ObjectNode actor = root.putObject("actor");
		if (auditLog.actorUserId() != null) {
			actor.put("id", auditLog.actorUserId().toString());
		}
		else {
			actor.putNull("id");
		}
		if (auditLog.actorUsername() != null) {
			actor.put("username", auditLog.actorUsername());
		}
		else {
			actor.putNull("username");
		}

		ObjectNode target = root.putObject("target");
		if (auditLog.targetType() != null) {
			target.put("type", auditLog.targetType());
		}
		else {
			target.putNull("type");
		}
		if (auditLog.targetId() != null) {
			target.put("id", auditLog.targetId());
		}
		else {
			target.putNull("id");
		}

		ObjectNode attributes = root.putObject("attributes");
		attributes.put("source", "warden");
		return this.jsonMapper.writeValueAsString(root);
	}

	private String buildPingPayloadJson(
			UUID eventId,
			UUID realmId,
			String realmName,
			UUID webhookId,
			String actorUsername,
			Instant occurredAt
	) {
		ObjectNode root = this.jsonMapper.createObjectNode();
		root.put("eventId", eventId.toString());
		root.put("type", WebhookEventCatalog.PING_EVENT_TYPE);
		root.put("realm", realmName);
		root.put("realmId", realmId.toString());
		root.put("occurredAt", occurredAt.toString());

		ObjectNode actor = root.putObject("actor");
		actor.putNull("id");
		if (actorUsername != null && !actorUsername.isBlank()) {
			actor.put("username", actorUsername);
		}
		else {
			actor.putNull("username");
		}

		ObjectNode target = root.putObject("target");
		target.put("type", "WEBHOOK");
		target.put("id", webhookId.toString());

		ObjectNode attributes = root.putObject("attributes");
		attributes.put("source", "warden");
		attributes.put("ping", true);
		return this.jsonMapper.writeValueAsString(root);
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

}
