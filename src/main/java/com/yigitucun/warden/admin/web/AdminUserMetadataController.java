package com.yigitucun.warden.admin.web;

import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserMetadataUpdateResult;
import com.yigitucun.warden.user.application.UserMetadataValidationException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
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
@RequestMapping("/admin/realms/{realm}/users")
class AdminUserMetadataController {

	private final UserService userService;
	private final AuditLogService auditLogService;
	private final AdminUserViewSupport support;
	private final WardenLocalizer localizer;

	AdminUserMetadataController(
			UserService userService,
			AuditLogService auditLogService,
			AdminUserViewSupport support,
			WardenLocalizer localizer
	) {
		this.userService = userService;
		this.auditLogService = auditLogService;
		this.support = support;
		this.localizer = localizer;
	}

	@PostMapping("/{id}/metadata")
	public String updateMetadata(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "publicMetadata", defaultValue = "{}") String publicMetadata,
			@RequestParam(name = "privateMetadata", defaultValue = "{}") String privateMetadata,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);

		try {
			UserMetadataUpdateResult result = this.userService.updateMetadata(
					realm.id(), existing.id(), publicMetadata, privateMetadata);
			if (result.hasChanges()) {
				this.auditLogService.recordForActor(
						realm.id(),
						authentication,
						AuditAction.USER_METADATA_UPDATED,
						"USER",
						result.user().id().toString(),
						request,
						result.auditDetails()
				);
			}
			String statusMessage = this.localizer.text("admin.users.metadata.status.updated");
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", result.user());
				model.addAttribute("publicMetadataJson",
						com.yigitucun.warden.user.application.UserMetadataValidator.formatPretty(result.user().publicMetadata()));
				model.addAttribute("privateMetadataJson",
						com.yigitucun.warden.user.application.UserMetadataValidator.formatPretty(result.user().privateMetadata()));
				model.addAttribute("metadataErrorMessage", null);
				model.addAttribute("metadataStatusMessage", statusMessage);
				return "pages/admin/users/metadataSection";
			}
			redirectAttributes.addFlashAttribute("metadataStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/users/" + result.user().id() + "?tab=metadata";
		}
		catch (UserMetadataValidationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveErrorMessage(ex);
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				model.addAttribute("publicMetadataJson", publicMetadata);
				model.addAttribute("privateMetadataJson", privateMetadata);
				model.addAttribute("metadataErrorMessage", errorMessage);
				model.addAttribute("metadataStatusMessage", null);
				return "pages/admin/users/metadataSection";
			}
			this.support.populateDetailView(
					model, layout, realm, existing, "metadata",
					0, AdminUserViewSupport.DEFAULT_HISTORY_PAGE_SIZE, "", 0, 25, "", 0, 25);
			model.addAttribute("publicMetadataJson", publicMetadata);
			model.addAttribute("privateMetadataJson", privateMetadata);
			model.addAttribute("metadataErrorMessage", errorMessage);
			model.addAttribute("metadataStatusMessage", null);
			return "pages/admin/users/detail";
		}
	}

	private String resolveErrorMessage(UserMetadataValidationException ex) {
		String message = ex.getMessage() != null ? ex.getMessage() : "";
		String field = message.startsWith("private_metadata")
				? this.localizer.text("admin.users.metadata.private.title")
				: this.localizer.text("admin.users.metadata.public.title");
		String lower = message.toLowerCase(java.util.Locale.ROOT);
		if (lower.contains("nesting depth")) {
			return this.localizer.text("admin.users.metadata.error.tooDeep", field);
		}
		if (lower.contains("maximum allowed size") || lower.contains("exceeds")) {
			return this.localizer.text("admin.users.metadata.error.tooLarge", field);
		}
		if (lower.contains("json object")) {
			return this.localizer.text("admin.users.metadata.error.mustBeObject", field);
		}
		return this.localizer.text("admin.users.metadata.error.invalidJson", field);
	}

}
