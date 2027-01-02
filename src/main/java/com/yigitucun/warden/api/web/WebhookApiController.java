package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.WebhookApiDtos.CreateWebhookRequest;
import com.yigitucun.warden.api.web.dto.WebhookApiDtos.UpdateWebhookRequest;
import com.yigitucun.warden.api.web.dto.WebhookApiDtos.WebhookCreatedResponse;
import com.yigitucun.warden.api.web.dto.WebhookApiDtos.WebhookDeliveryResponse;
import com.yigitucun.warden.api.web.dto.WebhookApiDtos.WebhookResponse;
import com.yigitucun.warden.api.web.dto.WebhookApiDtos.WebhookSecretRotationResponse;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.webhook.application.WebhookNotFoundException;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.application.WebhookValidationException;
import com.yigitucun.warden.webhook.application.WebhookWithSecret;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import com.yigitucun.warden.webhook.domain.WebhookDelivery;
import com.yigitucun.warden.webhook.domain.WebhookDeliveryStatus;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/webhooks", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Webhooks", description = "Manage outbound HMAC-signed realm webhooks and inspect delivery history.")
public class WebhookApiController {

	private final RealmService realmService;
	private final WebhookService webhookService;
	private final AdminApiAuditHelper auditHelper;

	public WebhookApiController(
			RealmService realmService,
			WebhookService webhookService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.webhookService = webhookService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	@Operation(summary = "List realm webhooks", description = "Returns all configured webhooks for the realm without exposing signing secrets.")
	public List<WebhookResponse> list(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		return this.webhookService.findAllByRealm(realm.id()).stream()
				.map(WebhookResponse::from)
				.toList();
	}

	@GetMapping("/{webhookId}")
	@Operation(summary = "Get webhook by ID", description = "Returns a single webhook configuration without exposing its signing secret.")
	public WebhookResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("webhookId") UUID webhookId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		RealmWebhook webhook = this.webhookService.findByRealmAndId(realm.id(), webhookId)
				.orElseThrow(() -> new WebhookNotFoundException("Webhook not found: " + webhookId));
		return WebhookResponse.from(webhook);
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	@Operation(summary = "Create webhook", description = "Creates a new webhook with SSRF target validation and returns the generated signing secret once.")
	public ResponseEntity<WebhookCreatedResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateWebhookRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		boolean enabled = body.enabled() == null || body.enabled();
		WebhookWithSecret created = this.webhookService.create(
				realm.id(),
				body.name(),
				body.targetUrl(),
				enabled,
				body.eventTypes() != null ? body.eventTypes() : List.of(),
				webhook -> this.auditHelper.record(
						realm.id(),
						authentication,
						AuditAction.WEBHOOK_CREATED,
						"WEBHOOK",
						webhook.id().toString(),
						request,
						webhook.name()
				)
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/webhooks/" + created.webhook().id());
		return ResponseEntity.created(location)
				.body(WebhookCreatedResponse.from(created.webhook(), created.rawSecret()));
	}

	@PutMapping(path = "/{webhookId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Operation(summary = "Update webhook", description = "Updates webhook metadata, target URL (with SSRF validation), enabled state, and subscribed event types.")
	public WebhookResponse update(
			@PathVariable("realm") String realmSlug,
			@PathVariable("webhookId") UUID webhookId,
			@RequestBody UpdateWebhookRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		boolean enabled = body.enabled() == null || body.enabled();
		RealmWebhook updated = this.webhookService.update(
				realm.id(),
				webhookId,
				body.name(),
				body.targetUrl(),
				enabled,
				body.eventTypes() != null ? body.eventTypes() : List.of(),
				saved -> this.auditHelper.record(
						realm.id(),
						authentication,
						AuditAction.WEBHOOK_UPDATED,
						"WEBHOOK",
						saved.id().toString(),
						request,
						saved.name()
				)
		);
		return WebhookResponse.from(updated);
	}

	@DeleteMapping("/{webhookId}")
	@Transactional
	@Operation(summary = "Delete webhook", description = "Deletes a webhook and its associated delivery history within the realm.")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("webhookId") UUID webhookId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		RealmWebhook existing = this.webhookService.findByRealmAndId(realm.id(), webhookId)
				.orElseThrow(() -> new WebhookNotFoundException("Webhook not found: " + webhookId));
		this.webhookService.delete(realm.id(), webhookId);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.WEBHOOK_DELETED,
				"WEBHOOK",
				webhookId.toString(),
				request,
				existing.name()
		);
		return ResponseEntity.noContent().build();
	}

	@PostMapping("/{webhookId}/rotate-secret")
	@Transactional
	@Operation(summary = "Rotate webhook signing secret", description = "Generates a new HMAC-SHA256 signing secret for the webhook and returns it once.")
	public WebhookSecretRotationResponse rotateSecret(
			@PathVariable("realm") String realmSlug,
			@PathVariable("webhookId") UUID webhookId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		WebhookWithSecret rotated = this.webhookService.rotateSecret(realm.id(), webhookId);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.WEBHOOK_SECRET_ROTATED,
				"WEBHOOK",
				rotated.webhook().id().toString(),
				request,
				rotated.webhook().name()
		);
		return WebhookSecretRotationResponse.from(rotated.webhook(), rotated.rawSecret());
	}

	@PostMapping("/{webhookId}/ping")
	@Operation(summary = "Send test ping", description = "Synchronously sends a signed webhook.ping test event to the webhook target URL.")
	public WebhookDeliveryResponse ping(
			@PathVariable("realm") String realmSlug,
			@PathVariable("webhookId") UUID webhookId,
			Authentication authentication
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		String actor = authentication != null ? authentication.getName() : null;
		WebhookDelivery delivery = this.webhookService.sendTestPing(realm.id(), webhookId, actor);
		return WebhookDeliveryResponse.from(delivery);
	}

	@GetMapping("/deliveries")
	@Operation(summary = "List recent webhook deliveries", description = "Returns recent outbound webhook delivery records for the realm, optionally filtered by webhookId, status, and limit.")
	public List<WebhookDeliveryResponse> listDeliveries(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "webhookId", required = false) UUID webhookId,
			@RequestParam(name = "status", required = false) @Nullable String status,
			@RequestParam(name = "limit", required = false) @Nullable Integer limit
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		WebhookDeliveryStatus parsedStatus = parseDeliveryStatus(status);
		int effectiveLimit = limit != null ? limit : 0;
		return this.webhookService.findRecentDeliveries(realm.id(), webhookId, parsedStatus, effectiveLimit).stream()
				.map(WebhookDeliveryResponse::from)
				.toList();
	}

	private static @Nullable WebhookDeliveryStatus parseDeliveryStatus(@Nullable String status) {
		if (status == null || status.isBlank()) {
			return null;
		}
		try {
			return WebhookDeliveryStatus.valueOf(status.trim().toUpperCase(Locale.ROOT));
		}
		catch (IllegalArgumentException ex) {
			throw new WebhookValidationException("Invalid webhook delivery status: " + status.trim());
		}
	}

	@PostMapping("/deliveries/{deliveryId}/retry")
	@Transactional
	@Operation(summary = "Retry failed or dead delivery", description = "Requeues a FAILED or DEAD webhook delivery for immediate redelivery.")
	public ResponseEntity<Void> retryDelivery(
			@PathVariable("realm") String realmSlug,
			@PathVariable("deliveryId") UUID deliveryId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		this.webhookService.retryDelivery(realm.id(), deliveryId);
		return ResponseEntity.accepted().build();
	}

}
