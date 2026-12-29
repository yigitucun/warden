package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClaimTemplateValidationException;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClaimTemplateSource;
import com.yigitucun.warden.client.domain.ClaimTemplateTarget;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenToastHeaders;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/clients")
class AdminClientClaimTemplateController {

	private final OAuth2ClientService clientService;
	private final AuditLogService auditLogService;
	private final AdminClientViewSupport support;
	private final WardenLocalizer localizer;

	AdminClientClaimTemplateController(
			OAuth2ClientService clientService,
			AuditLogService auditLogService,
			AdminClientViewSupport support,
			WardenLocalizer localizer
	) {
		this.clientService = clientService;
		this.auditLogService = auditLogService;
		this.support = support;
		this.localizer = localizer;
	}

	@PostMapping("/{id}/claim-templates")
	public String addRule(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "claimName", defaultValue = "") String claimName,
			@RequestParam(name = "source", defaultValue = "USER_PUBLIC_METADATA") String sourceRaw,
			@RequestParam(name = "path", defaultValue = "") String path,
			@RequestParam(name = "staticValue", defaultValue = "") String staticValueRaw,
			@RequestParam(name = "staticValueType", defaultValue = "string") String staticValueType,
			@RequestParam(name = "target", defaultValue = "ACCESS_TOKEN") String targetRaw,
			@RequestHeader(name = AdminClientViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);

		try {
			ClaimTemplateSource source = ClaimTemplateSource.parse(sourceRaw);
			ClaimTemplateTarget target = ClaimTemplateTarget.parse(targetRaw);
			String normalizedPath = source.requiresPath() ? path.trim() : null;
			Object normalizedStatic = null;
			if (source.requiresStaticValue()) {
				normalizedStatic = parseStaticValue(staticValueRaw, staticValueType);
			}
			List<ClaimTemplateRule> updatedRules = new ArrayList<>(existing.claimTemplates());
			updatedRules.add(new ClaimTemplateRule(claimName.trim(), source, normalizedPath, normalizedStatic, target));
			OAuth2Client updated = this.clientService.updateClaimTemplates(realm.id(), existing.id(), updatedRules);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.CLIENT_UPDATED,
					"CLIENT",
					updated.id().toString(),
					request,
					updated.clientId() + " (claim_templates)"
			);
			String statusMessage = this.localizer.text("admin.clients.claimTemplates.status.added", claimName.trim());
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				populateTabModel(model, layout, realm, updated, null, statusMessage,
						"", "USER_PUBLIC_METADATA", "", "", "string", "ACCESS_TOKEN");
				return "pages/admin/clients/claimTemplatesTab";
			}
			redirectAttributes.addFlashAttribute("claimTemplateStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + updated.id()
					+ "?tab=" + AdminClientViewSupport.TAB_CLAIM_TEMPLATES;
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveErrorMessage(ex);
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				populateTabModel(model, layout, realm, existing, errorMessage, null,
						claimName, sourceRaw, path, staticValueRaw, staticValueType, targetRaw);
				return "pages/admin/clients/claimTemplatesTab";
			}
			this.support.populateDetailDefaults(
					model, layout, realm, existing, AdminClientForm.fromClient(existing),
					AdminClientViewSupport.TAB_CLAIM_TEMPLATES);
			populateTabModel(model, layout, realm, existing, errorMessage, null,
					claimName, sourceRaw, path, staticValueRaw, staticValueType, targetRaw);
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/claim-templates/{index}/delete")
	public String removeRule(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@PathVariable("index") int index,
			@RequestHeader(name = AdminClientViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);

		List<ClaimTemplateRule> rules = new ArrayList<>(existing.claimTemplates());
		if (index < 0 || index >= rules.size()) {
			response.setStatus(HttpStatus.NOT_FOUND.value());
			String errorMessage = this.localizer.text("admin.clients.claimTemplates.error.notFound");
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				populateTabModel(model, layout, realm, existing, errorMessage, null,
						"", "USER_PUBLIC_METADATA", "", "", "string", "ACCESS_TOKEN");
				return "pages/admin/clients/claimTemplatesTab";
			}
			redirectAttributes.addFlashAttribute("claimTemplateErrorMessage", errorMessage);
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + existing.id()
					+ "?tab=" + AdminClientViewSupport.TAB_CLAIM_TEMPLATES;
		}
		ClaimTemplateRule removed = rules.remove(index);
		OAuth2Client updated = this.clientService.updateClaimTemplates(realm.id(), existing.id(), rules);
		this.auditLogService.recordForActor(
				realm.id(),
				authentication,
				AuditAction.CLIENT_UPDATED,
				"CLIENT",
				updated.id().toString(),
				request,
				updated.clientId() + " (claim_templates)"
		);
		String statusMessage = this.localizer.text("admin.clients.claimTemplates.status.removed", removed.claimName());
		if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
			WardenToastHeaders.addSuccess(response, statusMessage);
			populateTabModel(model, layout, realm, updated, null, statusMessage,
					"", "USER_PUBLIC_METADATA", "", "", "string", "ACCESS_TOKEN");
			return "pages/admin/clients/claimTemplatesTab";
		}
		redirectAttributes.addFlashAttribute("claimTemplateStatusMessage", statusMessage);
		return "redirect:/admin/realms/" + realm.name() + "/clients/" + updated.id()
				+ "?tab=" + AdminClientViewSupport.TAB_CLAIM_TEMPLATES;
	}

	private static Object parseStaticValue(String rawValue, String valueType) {
		if ("boolean".equalsIgnoreCase(valueType)) {
			String trimmed = rawValue != null ? rawValue.trim().toLowerCase(Locale.ROOT) : "";
			if ("true".equals(trimmed)) {
				return Boolean.TRUE;
			}
			if ("false".equals(trimmed)) {
				return Boolean.FALSE;
			}
			throw new ClaimTemplateValidationException("Boolean static value must be 'true' or 'false'");
		}
		return rawValue != null ? rawValue.trim() : "";
	}

	private void populateTabModel(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			OAuth2Client client,
			String errorMessage,
			String statusMessage,
			String formName,
			String formSource,
			String formPath,
			String formStaticValue,
			String formStaticType,
			String formTarget
	) {
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("client", client);
		model.addAttribute("claimTemplates", client.claimTemplates());
		model.addAttribute("claimTemplateErrorMessage", errorMessage);
		model.addAttribute("claimTemplateStatusMessage", statusMessage);
		model.addAttribute("claimTemplateFormName", formName);
		model.addAttribute("claimTemplateFormSource", formSource);
		model.addAttribute("claimTemplateFormPath", formPath);
		model.addAttribute("claimTemplateFormStaticValue", formStaticValue);
		model.addAttribute("claimTemplateFormStaticType", formStaticType);
		model.addAttribute("claimTemplateFormTarget", formTarget);
	}

	private String resolveErrorMessage(IllegalArgumentException ex) {
		String message = ex.getMessage() != null ? ex.getMessage() : "";
		String lower = message.toLowerCase(Locale.ROOT);
		if (lower.contains("reserved")) {
			return this.localizer.text("admin.clients.claimTemplates.error.reserved");
		}
		if (lower.contains("exceed") && lower.contains("rules")) {
			return this.localizer.text("admin.clients.claimTemplates.error.maxRules");
		}
		if (lower.contains("duplicate")) {
			return this.localizer.text("admin.clients.claimTemplates.error.duplicate");
		}
		if (lower.contains("path")) {
			return this.localizer.text("admin.clients.claimTemplates.error.invalidPath");
		}
		if (lower.contains("static value")) {
			return this.localizer.text("admin.clients.claimTemplates.error.invalidStaticValue");
		}
		if (lower.contains("claim name")) {
			return this.localizer.text("admin.clients.claimTemplates.error.invalidClaimName");
		}
		return this.localizer.text("admin.clients.claimTemplates.error.validationFailed");
	}

}
