package com.yigitucun.warden.admin.web;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.webhook.application.WebhookNotFoundException;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.application.WebhookValidationException;
import com.yigitucun.warden.webhook.application.WebhookWithSecret;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import com.yigitucun.warden.webhook.domain.WebhookDelivery;
import com.yigitucun.warden.webhook.domain.WebhookDeliveryStatus;
import com.yigitucun.warden.webhook.domain.WebhookEventCatalog;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/webhooks")
public class AdminWebhookController {

	private final RealmService realmService;
	private final WebhookService webhookService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminWebhookController(
			RealmService realmService,
			WebhookService webhookService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.webhookService = webhookService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "edit", required = false) UUID editId,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("webhooks", realm.name(), authentication, csrfToken);
		List<RealmWebhook> webhooks = this.webhookService.findAllByRealm(realm.id());
		List<WebhookDelivery> deliveries = this.webhookService.findRecentDeliveries(realm.id());

		RealmWebhook editingWebhook = null;
		if (editId != null) {
			editingWebhook = this.webhookService.findByRealmAndId(realm.id(), editId)
					.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Webhook not found"));
		}

		Map<UUID, String> webhookNames = new HashMap<>();
		for (RealmWebhook webhook : webhooks) {
			webhookNames.put(webhook.id(), webhook.name());
		}

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("webhooks", webhooks);
		model.addAttribute("deliveries", deliveries);
		model.addAttribute("webhookNames", webhookNames);
		model.addAttribute("editingWebhook", editingWebhook);
		model.addAttribute("eventCategories", WebhookEventCatalog.categorizedEventTypes());
		model.addAttribute("availableEventTypes", WebhookEventCatalog.allowedEventTypes());
		if (!model.containsAttribute("generatedWebhookSecret")) {
			model.addAttribute("generatedWebhookSecret", null);
		}
		if (!model.containsAttribute("webhookStatusMessage")) {
			model.addAttribute("webhookStatusMessage", null);
		}
		if (!model.containsAttribute("webhookErrorMessage")) {
			model.addAttribute("webhookErrorMessage", null);
		}
		return "pages/admin/webhooks/list";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "targetUrl", defaultValue = "") String targetUrl,
			@RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
			@RequestParam(name = "eventTypes", required = false) List<String> eventTypes,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			WebhookWithSecret created = this.webhookService.create(
					realm.id(),
					name,
					targetUrl,
					enabled,
					eventTypes != null ? eventTypes : List.of()
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.WEBHOOK_CREATED,
					"WEBHOOK",
					created.webhook().id().toString(),
					request,
					created.webhook().name()
			);
			redirectAttributes.addFlashAttribute("generatedWebhookSecret", created.rawSecret());
			redirectAttributes.addFlashAttribute("webhookStatusMessage",
					this.localizer.text("admin.webhooks.status.created", created.webhook().name()));
		}
		catch (WebhookValidationException ex) {
			redirectAttributes.addFlashAttribute("webhookErrorMessage", ex.getMessage());
		}
		return "redirect:/admin/realms/" + realm.name() + "/webhooks";
	}

	@PostMapping("/{webhookId}")
	public String update(
			@PathVariable("realm") String realmName,
			@PathVariable("webhookId") UUID webhookId,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "targetUrl", defaultValue = "") String targetUrl,
			@RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
			@RequestParam(name = "eventTypes", required = false) List<String> eventTypes,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			RealmWebhook updated = this.webhookService.update(
					realm.id(),
					webhookId,
					name,
					targetUrl,
					enabled,
					eventTypes != null ? eventTypes : List.of()
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.WEBHOOK_UPDATED,
					"WEBHOOK",
					updated.id().toString(),
					request,
					updated.name()
			);
			redirectAttributes.addFlashAttribute("webhookStatusMessage",
					this.localizer.text("admin.webhooks.status.updated", updated.name()));
		}
		catch (WebhookNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		catch (WebhookValidationException ex) {
			redirectAttributes.addFlashAttribute("webhookErrorMessage", ex.getMessage());
			return "redirect:/admin/realms/" + realm.name() + "/webhooks?edit=" + webhookId;
		}
		return "redirect:/admin/realms/" + realm.name() + "/webhooks";
	}

	@PostMapping("/{webhookId}/rotate-secret")
	public String rotateSecret(
			@PathVariable("realm") String realmName,
			@PathVariable("webhookId") UUID webhookId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			WebhookWithSecret rotated = this.webhookService.rotateSecret(realm.id(), webhookId);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.WEBHOOK_SECRET_ROTATED,
					"WEBHOOK",
					rotated.webhook().id().toString(),
					request,
					rotated.webhook().name()
			);
			redirectAttributes.addFlashAttribute("generatedWebhookSecret", rotated.rawSecret());
			redirectAttributes.addFlashAttribute("webhookStatusMessage",
					this.localizer.text("admin.webhooks.status.rotated", rotated.webhook().name()));
		}
		catch (WebhookNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		return "redirect:/admin/realms/" + realm.name() + "/webhooks";
	}

	@PostMapping("/{webhookId}/ping")
	public String sendTestPing(
			@PathVariable("realm") String realmName,
			@PathVariable("webhookId") UUID webhookId,
			Authentication authentication,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			String actor = authentication != null ? authentication.getName() : null;
			WebhookDelivery delivery = this.webhookService.sendTestPing(realm.id(), webhookId, actor);
			if (delivery.status() == WebhookDeliveryStatus.SUCCEEDED) {
				redirectAttributes.addFlashAttribute("webhookStatusMessage",
						this.localizer.text("admin.webhooks.status.pingSucceeded", delivery.lastHttpStatus()));
			}
			else {
				redirectAttributes.addFlashAttribute("webhookErrorMessage",
						this.localizer.text("admin.webhooks.status.pingFailed",
								delivery.lastError() != null ? delivery.lastError() : "HTTP " + delivery.lastHttpStatus()));
			}
		}
		catch (WebhookNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		return "redirect:/admin/realms/" + realm.name() + "/webhooks";
	}

	@PostMapping("/{webhookId}/delete")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("webhookId") UUID webhookId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			RealmWebhook existing = this.webhookService.findByRealmAndId(realm.id(), webhookId)
					.orElseThrow(() -> new WebhookNotFoundException("Webhook not found: " + webhookId));
			this.webhookService.delete(realm.id(), webhookId);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.WEBHOOK_DELETED,
					"WEBHOOK",
					webhookId.toString(),
					request,
					existing.name()
			);
			redirectAttributes.addFlashAttribute("webhookStatusMessage",
					this.localizer.text("admin.webhooks.status.deleted", existing.name()));
		}
		catch (WebhookNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		return "redirect:/admin/realms/" + realm.name() + "/webhooks";
	}

	@PostMapping("/deliveries/{deliveryId}/retry")
	public String retryDelivery(
			@PathVariable("realm") String realmName,
			@PathVariable("deliveryId") UUID deliveryId,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			this.webhookService.retryDelivery(realm.id(), deliveryId);
			redirectAttributes.addFlashAttribute("webhookStatusMessage",
					this.localizer.text("admin.webhooks.status.retried"));
		}
		catch (WebhookNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		catch (WebhookValidationException ex) {
			redirectAttributes.addFlashAttribute("webhookErrorMessage", ex.getMessage());
		}
		return "redirect:/admin/realms/" + realm.name() + "/webhooks";
	}

	public static String statusBadgeVariant(WebhookDeliveryStatus status) {
		if (status == null) {
			return "outline";
		}
		return switch (status) {
			case SUCCEEDED -> "outline";
			case PENDING -> "secondary";
			case FAILED, DEAD -> "destructive";
		};
	}

	public static String statusBadgeTone(WebhookDeliveryStatus status) {
		if (status == null) {
			return "neutral";
		}
		return switch (status) {
			case SUCCEEDED -> "success";
			case PENDING -> "info";
			case FAILED, DEAD -> "danger";
		};
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

}
