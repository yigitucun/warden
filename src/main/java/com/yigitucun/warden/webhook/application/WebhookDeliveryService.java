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

import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import com.yigitucun.warden.webhook.domain.WebhookDelivery;
import com.yigitucun.warden.webhook.domain.WebhookDeliveryStatus;
import com.yigitucun.warden.webhook.domain.WebhookEventCatalog;
import com.yigitucun.warden.webhook.infrastructure.RealmWebhookRepository;
import com.yigitucun.warden.webhook.infrastructure.WebhookDeliveryRepository;
import com.yigitucun.warden.webhook.infrastructure.WebhookHttpClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

@Service
public class WebhookDeliveryService {

	private static final Logger log = LoggerFactory.getLogger(WebhookDeliveryService.class);
	private static final Duration CLAIM_LEASE_DURATION = Duration.ofMinutes(2);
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
			JsonMapper jsonMapper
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
				Clock.systemUTC()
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
				clock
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
					0,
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
				this.deliveryRepository.claimDueDeliveries(current, leaseUntil, this.properties.getBatchSize()));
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

	private void deliverSinglePreloaded(WebhookDelivery delivery, Optional<RealmWebhook> webhookOpt) {

		Instant attemptTime = now();
		int nextAttemptNumber = delivery.attemptCount() + 1;

		if (webhookOpt.isEmpty() || (!webhookOpt.get().enabled() && !WebhookEventCatalog.PING_EVENT_TYPE.equals(delivery.eventType()))) {
			this.transactionTemplate.executeWithoutResult(status -> this.deliveryRepository.markFailedOrDead(
					delivery.id(),
					WebhookDeliveryStatus.DEAD,
					nextAttemptNumber,
					attemptTime,
					null,
					"Webhook is disabled or no longer exists"
			));
			return;
		}

		RealmWebhook webhook = webhookOpt.get();
		String decryptedSecret;
		try {
			decryptedSecret = this.keyEncryptionService.decrypt(webhook.secretEncrypted());
		}
		catch (RuntimeException ex) {
			log.error("Failed to decrypt signing secret for webhook {} in realm {}", webhook.id(), webhook.realmId());
			recordFailure(delivery, nextAttemptNumber, attemptTime, null, "Failed to decrypt webhook signing secret");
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
			this.transactionTemplate.executeWithoutResult(status -> this.deliveryRepository.markSucceeded(
					delivery.id(),
					nextAttemptNumber,
					result.httpStatus(),
					attemptTime
			));
		}
		else {
			recordFailure(delivery, nextAttemptNumber, attemptTime, result.httpStatus(), result.errorMessage());
		}
	}

	private void recordFailure(
			WebhookDelivery delivery,
			int attemptNumber,
			Instant attemptTime,
			Integer httpStatus,
			String errorMessage
	) {
		int maxAttempts = this.properties.getMaxAttempts();
		if (attemptNumber >= maxAttempts) {
			this.transactionTemplate.executeWithoutResult(status -> this.deliveryRepository.markFailedOrDead(
					delivery.id(),
					WebhookDeliveryStatus.DEAD,
					attemptNumber,
					attemptTime,
					httpStatus,
					errorMessage
			));
		}
		else {
			Duration delay = computeBackoff(attemptNumber);
			Instant nextAttemptAt = attemptTime.plus(delay);
			this.transactionTemplate.executeWithoutResult(status -> this.deliveryRepository.markFailedOrDead(
					delivery.id(),
					WebhookDeliveryStatus.FAILED,
					attemptNumber,
					nextAttemptAt,
					httpStatus,
					errorMessage
			));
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
