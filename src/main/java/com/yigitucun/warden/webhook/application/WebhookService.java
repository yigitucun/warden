package com.yigitucun.warden.webhook.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Supplier;

import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import com.yigitucun.warden.webhook.domain.WebhookDelivery;
import com.yigitucun.warden.webhook.domain.WebhookDeliveryStatus;
import com.yigitucun.warden.webhook.domain.WebhookEventCatalog;
import com.yigitucun.warden.webhook.infrastructure.RealmWebhookRepository;
import com.yigitucun.warden.webhook.infrastructure.WebhookDeliveryRepository;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class WebhookService {

	private static final int MAX_NAME_LENGTH = 128;
	private static final int DEFAULT_RECENT_DELIVERIES_LIMIT = 50;
	private static final int MAX_RECENT_DELIVERIES_LIMIT = 200;

	private final RealmWebhookRepository webhookRepository;
	private final WebhookDeliveryRepository deliveryRepository;
	private final KeyEncryptionService keyEncryptionService;
	private final WebhookUrlValidator urlValidator;
	private final WebhookDeliveryService deliveryService;
	private final RealmWebhookCache realmWebhookCache;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	@Autowired
	public WebhookService(
			RealmWebhookRepository webhookRepository,
			WebhookDeliveryRepository deliveryRepository,
			KeyEncryptionService keyEncryptionService,
			WebhookUrlValidator urlValidator,
			WebhookDeliveryService deliveryService,
			RealmWebhookCache realmWebhookCache,
			PlatformTransactionManager transactionManager
	) {
		this(
				webhookRepository,
				deliveryRepository,
				keyEncryptionService,
				urlValidator,
				deliveryService,
				realmWebhookCache,
				Clock.systemUTC(),
				transactionManager
		);
	}

	public WebhookService(
			RealmWebhookRepository webhookRepository,
			WebhookDeliveryRepository deliveryRepository,
			KeyEncryptionService keyEncryptionService,
			WebhookUrlValidator urlValidator,
			WebhookDeliveryService deliveryService
	) {
		this(
				webhookRepository,
				deliveryRepository,
				keyEncryptionService,
				urlValidator,
				deliveryService,
				null,
				Clock.systemUTC(),
				null
		);
	}

	WebhookService(
			RealmWebhookRepository webhookRepository,
			WebhookDeliveryRepository deliveryRepository,
			KeyEncryptionService keyEncryptionService,
			WebhookUrlValidator urlValidator,
			WebhookDeliveryService deliveryService,
			Clock clock
	) {
		this(
				webhookRepository,
				deliveryRepository,
				keyEncryptionService,
				urlValidator,
				deliveryService,
				null,
				clock,
				null
		);
	}

	WebhookService(
			RealmWebhookRepository webhookRepository,
			WebhookDeliveryRepository deliveryRepository,
			KeyEncryptionService keyEncryptionService,
			WebhookUrlValidator urlValidator,
			WebhookDeliveryService deliveryService,
			RealmWebhookCache realmWebhookCache,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this.webhookRepository = webhookRepository;
		this.deliveryRepository = deliveryRepository;
		this.keyEncryptionService = keyEncryptionService;
		this.urlValidator = urlValidator;
		this.deliveryService = deliveryService;
		this.realmWebhookCache = realmWebhookCache;
		this.clock = clock;
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
	}

	public List<RealmWebhook> findAllByRealm(UUID realmId) {
		requireRealmId(realmId);
		return executeRead(() -> this.webhookRepository.findAllByRealmId(realmId));
	}

	public Optional<RealmWebhook> findByRealmAndId(UUID realmId, UUID webhookId) {
		requireRealmId(realmId);
		if (webhookId == null) {
			return Optional.empty();
		}
		return executeRead(() -> this.webhookRepository.findByRealmIdAndId(realmId, webhookId));
	}

	public List<WebhookDelivery> findRecentDeliveries(UUID realmId) {
		return findRecentDeliveries(realmId, null, null, DEFAULT_RECENT_DELIVERIES_LIMIT);
	}

	public List<WebhookDelivery> findRecentDeliveries(
			UUID realmId,
			@Nullable UUID webhookId,
			@Nullable WebhookDeliveryStatus status,
			int limit
	) {
		requireRealmId(realmId);
		int effectiveLimit = limit <= 0
				? DEFAULT_RECENT_DELIVERIES_LIMIT
				: Math.min(limit, MAX_RECENT_DELIVERIES_LIMIT);
		return executeRead(() -> this.deliveryRepository.findRecentByRealmId(realmId, webhookId, status, effectiveLimit));
	}

	public record PreparedWebhookInput(
			String name,
			String targetUrl,
			List<String> eventTypes,
			@Nullable String rawSecret
	) {

		public PreparedWebhookInput {
			eventTypes = eventTypes == null ? List.of() : List.copyOf(eventTypes);
		}

		@Override
		public String toString() {
			return "PreparedWebhookInput[name=" + this.name
					+ ", targetUrl=" + this.targetUrl
					+ ", eventTypes=" + this.eventTypes
					+ ", rawSecret=" + (this.rawSecret != null ? "[REDACTED]" : "null")
					+ "]";
		}

	}

	public PreparedWebhookInput prepareInput(
			String name,
			String targetUrl,
			List<String> eventTypes,
			@Nullable String rawSecret
	) {
		String validatedName = validateName(name);
		// Run blocking DNS resolution and SSRF validation strictly outside any DB transaction.
		String validatedUrl = this.urlValidator.validateAndResolve(targetUrl).toString();
		List<String> validatedEvents = validateEventTypes(eventTypes);
		String normalizedSecret = (rawSecret == null || rawSecret.isBlank()) ? null : rawSecret.trim();
		return new PreparedWebhookInput(validatedName, validatedUrl, validatedEvents, normalizedSecret);
	}

	public WebhookWithSecret createPrepared(UUID realmId, PreparedWebhookInput prepared, boolean enabled) {
		requireRealmId(realmId);
		Objects.requireNonNull(prepared, "Prepared webhook input must not be null");
		UUID webhookId = UUID.randomUUID();
		String rawSecret = prepared.rawSecret() != null ? prepared.rawSecret() : WebhookSigner.generateSecret();
		String encryptedSecret = this.keyEncryptionService.encrypt(
				rawSecret,
				EncryptionContext.webhookSecret(realmId, webhookId)
		);
		return executeWrite(() -> {
			Instant timestamp = now();
			RealmWebhook webhook = new RealmWebhook(
					webhookId,
					realmId,
					prepared.name(),
					prepared.targetUrl(),
					encryptedSecret,
					enabled,
					prepared.eventTypes(),
					timestamp,
					timestamp
			);
			this.webhookRepository.insert(webhook);
			evictEnabledWebhooks(realmId);
			return new WebhookWithSecret(webhook, rawSecret);
		});
	}

	public RealmWebhook updatePrepared(
			UUID realmId,
			UUID webhookId,
			PreparedWebhookInput prepared,
			boolean enabled
	) {
		requireRealmId(realmId);
		Objects.requireNonNull(prepared, "Prepared webhook input must not be null");
		if (webhookId == null) {
			throw new WebhookNotFoundException("Webhook not found: null");
		}
		String encryptedNewSecret = prepared.rawSecret() != null
				? this.keyEncryptionService.encrypt(
						prepared.rawSecret(),
						EncryptionContext.webhookSecret(realmId, webhookId)
				)
				: null;
		return executeWrite(() -> {
			RealmWebhook existing = this.webhookRepository.findByRealmIdAndId(realmId, webhookId)
					.orElseThrow(() -> new WebhookNotFoundException("Webhook not found: " + webhookId));
			Instant timestamp = now();
			String effectiveSecret = encryptedNewSecret != null ? encryptedNewSecret : existing.secretEncrypted();
			RealmWebhook updated = new RealmWebhook(
					existing.id(),
					existing.realmId(),
					prepared.name(),
					prepared.targetUrl(),
					effectiveSecret,
					enabled,
					prepared.eventTypes(),
					existing.createdAt(),
					timestamp
			);
			int rows = this.webhookRepository.update(updated);
			if (rows == 0) {
				throw new WebhookNotFoundException("Webhook not found: " + webhookId);
			}
			if (encryptedNewSecret != null) {
				int secretRows = this.webhookRepository.updateSecret(realmId, webhookId, encryptedNewSecret, timestamp);
				if (secretRows == 0) {
					throw new WebhookNotFoundException("Webhook not found: " + webhookId);
				}
			}
			evictEnabledWebhooks(realmId);
			return updated;
		});
	}

	public WebhookWithSecret create(UUID realmId, String name, String targetUrl, boolean enabled, List<String> eventTypes) {
		return create(realmId, name, targetUrl, enabled, eventTypes, null);
	}

	public WebhookWithSecret create(
			UUID realmId,
			String name,
			String targetUrl,
			boolean enabled,
			List<String> eventTypes,
			@Nullable Consumer<RealmWebhook> postWriteAction
	) {
		requireRealmId(realmId);
		String validatedName = validateName(name);
		// Run blocking DNS resolution and SSRF validation before starting a DB transaction.
		String validatedUrl = this.urlValidator.validateAndResolve(targetUrl).toString();
		List<String> validatedEvents = validateEventTypes(eventTypes);

		UUID webhookId = UUID.randomUUID();
		String rawSecret = WebhookSigner.generateSecret();
		String encryptedSecret = this.keyEncryptionService.encrypt(
				rawSecret,
				EncryptionContext.webhookSecret(realmId, webhookId)
		);

		return executeWrite(() -> {
			Instant timestamp = now();
			RealmWebhook webhook = new RealmWebhook(
					webhookId,
					realmId,
					validatedName,
					validatedUrl,
					encryptedSecret,
					enabled,
					validatedEvents,
					timestamp,
					timestamp
			);
			this.webhookRepository.insert(webhook);
			if (postWriteAction != null) {
				postWriteAction.accept(webhook);
			}
			evictEnabledWebhooks(realmId);
			return new WebhookWithSecret(webhook, rawSecret);
		});
	}

	public RealmWebhook update(UUID realmId, UUID webhookId, String name, String targetUrl, boolean enabled, List<String> eventTypes) {
		return update(realmId, webhookId, name, targetUrl, enabled, eventTypes, null);
	}

	public RealmWebhook update(
			UUID realmId,
			UUID webhookId,
			String name,
			String targetUrl,
			boolean enabled,
			List<String> eventTypes,
			@Nullable Consumer<RealmWebhook> postWriteAction
	) {
		requireRealmId(realmId);
		// Short read-only check so missing/cross-realm IDs fail fast before DNS resolution.
		executeRead(() -> this.webhookRepository.findByRealmIdAndId(realmId, webhookId)
				.orElseThrow(() -> new WebhookNotFoundException("Webhook not found: " + webhookId)));

		String validatedName = validateName(name);
		// Run blocking DNS resolution and SSRF validation outside any DB transaction.
		String validatedUrl = this.urlValidator.validateAndResolve(targetUrl).toString();
		List<String> validatedEvents = validateEventTypes(eventTypes);

		return executeWrite(() -> {
			RealmWebhook existing = this.webhookRepository.findByRealmIdAndId(realmId, webhookId)
					.orElseThrow(() -> new WebhookNotFoundException("Webhook not found: " + webhookId));
			Instant timestamp = now();
			RealmWebhook updated = new RealmWebhook(
					existing.id(),
					existing.realmId(),
					validatedName,
					validatedUrl,
					existing.secretEncrypted(),
					enabled,
					validatedEvents,
					existing.createdAt(),
					timestamp
			);
			int rows = this.webhookRepository.update(updated);
			if (rows == 0) {
				throw new WebhookNotFoundException("Webhook not found: " + webhookId);
			}
			if (postWriteAction != null) {
				postWriteAction.accept(updated);
			}
			evictEnabledWebhooks(realmId);
			return updated;
		});
	}

	public WebhookWithSecret rotateSecret(UUID realmId, UUID webhookId) {
		requireRealmId(realmId);
		if (webhookId == null) {
			throw new WebhookNotFoundException("Webhook not found: null");
		}
		String rawSecret = WebhookSigner.generateSecret();
		String encryptedSecret = this.keyEncryptionService.encrypt(
				rawSecret,
				EncryptionContext.webhookSecret(realmId, webhookId)
		);
		return executeWrite(() -> {
			RealmWebhook existing = this.webhookRepository.findByRealmIdAndId(realmId, webhookId)
					.orElseThrow(() -> new WebhookNotFoundException("Webhook not found: " + webhookId));

			Instant timestamp = now();
			int rows = this.webhookRepository.updateSecret(realmId, webhookId, encryptedSecret, timestamp);
			if (rows == 0) {
				throw new WebhookNotFoundException("Webhook not found: " + webhookId);
			}
			evictEnabledWebhooks(realmId);
			RealmWebhook updated = new RealmWebhook(
					existing.id(),
					existing.realmId(),
					existing.name(),
					existing.targetUrl(),
					encryptedSecret,
					existing.enabled(),
					existing.eventTypes(),
					existing.createdAt(),
					timestamp
			);
			return new WebhookWithSecret(updated, rawSecret);
		});
	}

	public void delete(UUID realmId, UUID webhookId) {
		requireRealmId(realmId);
		executeWrite(() -> {
			int rows = this.webhookRepository.deleteByRealmIdAndId(realmId, webhookId);
			if (rows == 0) {
				throw new WebhookNotFoundException("Webhook not found: " + webhookId);
			}
			evictEnabledWebhooks(realmId);
			return null;
		});
	}

	@Transactional(propagation = Propagation.NOT_SUPPORTED)
	public WebhookDelivery sendTestPing(UUID realmId, UUID webhookId, String actorUsername) {
		requireRealmId(realmId);
		return this.deliveryService.enqueueAndDeliverPing(realmId, webhookId, actorUsername);
	}

	public void retryDelivery(UUID realmId, UUID deliveryId) {
		requireRealmId(realmId);
		executeWrite(() -> {
			WebhookDelivery delivery = this.deliveryRepository.findByRealmIdAndId(realmId, deliveryId)
					.orElseThrow(() -> new WebhookNotFoundException("Webhook delivery not found: " + deliveryId));
			if (!delivery.isRetryable()) {
				throw new WebhookValidationException("Only FAILED or DEAD deliveries can be retried.");
			}
			int rows = this.deliveryRepository.requeueForRetry(realmId, deliveryId, now());
			if (rows == 0) {
				throw new WebhookNotFoundException("Webhook delivery not found: " + deliveryId);
			}
			return null;
		});
	}

	private void evictEnabledWebhooks(UUID realmId) {
		if (this.realmWebhookCache != null) {
			this.realmWebhookCache.evict(realmId);
		}
	}

	private <T> T executeRead(Supplier<T> action) {
		return this.readTx.execute(status -> action.get());
	}

	private <T> T executeWrite(Supplier<T> action) {
		return this.writeTx.execute(status -> action.get());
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

	private static String validateName(String name) {
		if (name == null || name.isBlank()) {
			throw new WebhookValidationException("Webhook name is required.");
		}
		String trimmed = name.trim();
		if (trimmed.length() > MAX_NAME_LENGTH) {
			throw new WebhookValidationException("Webhook name must not exceed " + MAX_NAME_LENGTH + " characters.");
		}
		return trimmed;
	}

	private static List<String> validateEventTypes(List<String> eventTypes) {
		if (eventTypes == null || eventTypes.isEmpty()) {
			throw new WebhookValidationException("Select at least one event type.");
		}
		Set<String> normalized = new LinkedHashSet<>();
		for (String raw : eventTypes) {
			if (raw == null || raw.isBlank()) {
				continue;
			}
			String trimmed = raw.trim();
			if (!WebhookEventCatalog.isValidSubscription(trimmed)) {
				throw new WebhookValidationException("Unsupported webhook event type: " + trimmed);
			}
			normalized.add(trimmed);
		}
		if (normalized.isEmpty()) {
			throw new WebhookValidationException("Select at least one event type.");
		}
		if (normalized.contains(WebhookEventCatalog.WILDCARD)) {
			return List.of(WebhookEventCatalog.WILDCARD);
		}
		return new ArrayList<>(normalized);
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

}
