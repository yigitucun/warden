package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.delegatedadmin.application.DelegatedAdminConflictException;
import com.yigitucun.warden.delegatedadmin.application.DelegatedAdminNotFoundException;
import com.yigitucun.warden.delegatedadmin.application.DelegatedAdminValidationException;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminService;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminView;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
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
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/delegated-admins")
public class AdminDelegatedAdminController {

	private static final String HX_REQUEST_HEADER = "HX-Request";

	private final RealmService realmService;
	private final DelegatedRealmAdminService delegatedRealmAdminService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminDelegatedAdminController(
			RealmService realmService,
			DelegatedRealmAdminService delegatedRealmAdminService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.delegatedRealmAdminService = delegatedRealmAdminService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getNonMasterRealmOrReject(realmName);
		populateModel(model, realm, authentication, csrfToken, null, null, "", DelegatedAdminAccessLevel.REALM_ADMIN.name(), false);
		return "pages/admin/delegatedadmins/list";
	}

	@PostMapping
	public String grant(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "userId", defaultValue = "") String userIdRaw,
			@RequestParam(name = "accessLevel", defaultValue = "REALM_ADMIN") String accessLevelRaw,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getNonMasterRealmOrReject(realmName);
		UUID userId;
		DelegatedAdminAccessLevel accessLevel;
		try {
			userId = UUID.fromString(userIdRaw.trim());
			accessLevel = DelegatedAdminAccessLevel.parse(accessLevelRaw);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.delegatedAdmins.error.invalidInput");
			populateModel(model, realm, authentication, csrfToken, null, errorMessage, userIdRaw, accessLevelRaw, true);
			return isHtmxRequest(hxRequest) ? "pages/admin/delegatedadmins/delegatedAdminsSection" : "pages/admin/delegatedadmins/list";
		}

		UUID grantedByUserId = (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails details)
				? details.getUserId()
				: null;

		try {
			DelegatedRealmAdminView created = this.delegatedRealmAdminService.grant(
					realm.id(), userId, accessLevel, grantedByUserId);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.DELEGATED_ADMIN_GRANTED,
					"DELEGATED_ADMIN",
					created.userId().toString(),
					request,
					created.username() + ":" + created.accessLevel().name()
			);
			String statusMessage = this.localizer.text(
					"admin.delegatedAdmins.status.granted", created.username(), created.accessLevel().name());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				populateModel(model, realm, authentication, csrfToken, statusMessage, null, "", DelegatedAdminAccessLevel.REALM_ADMIN.name(), false);
				return "pages/admin/delegatedadmins/delegatedAdminsSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/delegated-admins";
		}
		catch (DelegatedAdminConflictException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.delegatedAdmins.error.alreadyAssigned");
			populateModel(model, realm, authentication, csrfToken, null, errorMessage, userIdRaw, accessLevelRaw, true);
			return isHtmxRequest(hxRequest) ? "pages/admin/delegatedadmins/delegatedAdminsSection" : "pages/admin/delegatedadmins/list";
		}
		catch (DelegatedAdminValidationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.delegatedAdmins.error.invalidUser");
			populateModel(model, realm, authentication, csrfToken, null, errorMessage, userIdRaw, accessLevelRaw, true);
			return isHtmxRequest(hxRequest) ? "pages/admin/delegatedadmins/delegatedAdminsSection" : "pages/admin/delegatedadmins/list";
		}
	}

	@PostMapping("/{userId}")
	public String update(
			@PathVariable("realm") String realmName,
			@PathVariable("userId") UUID userId,
			@RequestParam(name = "accessLevel", defaultValue = "REALM_ADMIN") String accessLevelRaw,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getNonMasterRealmOrReject(realmName);
		DelegatedAdminAccessLevel accessLevel;
		try {
			accessLevel = DelegatedAdminAccessLevel.parse(accessLevelRaw);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.delegatedAdmins.error.invalidInput");
			populateModel(model, realm, authentication, csrfToken, null, errorMessage, "", DelegatedAdminAccessLevel.REALM_ADMIN.name(), false);
			return isHtmxRequest(hxRequest) ? "pages/admin/delegatedadmins/delegatedAdminsSection" : "pages/admin/delegatedadmins/list";
		}

		try {
			DelegatedRealmAdminView updated = this.delegatedRealmAdminService.updateAccessLevel(
					realm.id(), userId, accessLevel);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.DELEGATED_ADMIN_UPDATED,
					"DELEGATED_ADMIN",
					updated.userId().toString(),
					request,
					updated.username() + ":" + updated.accessLevel().name()
			);
			String statusMessage = this.localizer.text(
					"admin.delegatedAdmins.status.updated", updated.username(), updated.accessLevel().name());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				populateModel(model, realm, authentication, csrfToken, statusMessage, null, "", DelegatedAdminAccessLevel.REALM_ADMIN.name(), false);
				return "pages/admin/delegatedadmins/delegatedAdminsSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/delegated-admins";
		}
		catch (DelegatedAdminNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
	}

	@DeleteMapping("/{userId}")
	public String revoke(
			@PathVariable("realm") String realmName,
			@PathVariable("userId") UUID userId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRevoke(realmName, userId, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{userId}/delete")
	public String revokeViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("userId") UUID userId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRevoke(realmName, userId, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	private String performRevoke(
			String realmName,
			UUID userId,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getNonMasterRealmOrReject(realmName);
		try {
			DelegatedRealmAdminView removed = this.delegatedRealmAdminService.revoke(realm.id(), userId);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.DELEGATED_ADMIN_REVOKED,
					"DELEGATED_ADMIN",
					removed.userId().toString(),
					request,
					removed.username() + ":" + removed.accessLevel().name()
			);
			String statusMessage = this.localizer.text("admin.delegatedAdmins.status.revoked", removed.username());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				populateModel(model, realm, authentication, csrfToken, statusMessage, null, "", DelegatedAdminAccessLevel.REALM_ADMIN.name(), false);
				return "pages/admin/delegatedadmins/delegatedAdminsSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/delegated-admins";
		}
		catch (DelegatedAdminNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
	}

	private void populateModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			String statusMessage,
			String errorMessage,
			String formUserId,
			String formAccessLevel,
			boolean openAssignModal
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("delegated-admins", realm.name(), authentication, csrfToken);
		List<DelegatedRealmAdminView> delegatedAdmins = this.delegatedRealmAdminService.listByTargetRealm(realm.id());
		List<User> candidates = this.delegatedRealmAdminService.findMasterUserCandidates(realm.id(), null, 100);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("delegatedAdmins", delegatedAdmins);
		model.addAttribute("candidates", candidates);
		model.addAttribute("formUserId", formUserId);
		model.addAttribute("formAccessLevel", formAccessLevel);
		model.addAttribute("openAssignModal", openAssignModal);
		if (statusMessage != null || !model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", statusMessage);
		}
		if (errorMessage != null || !model.containsAttribute("errorMessage")) {
			model.addAttribute("errorMessage", errorMessage);
		}
	}

	private Realm getNonMasterRealmOrReject(String realmName) {
		Realm realm = this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
		if (realm.isMaster()) {
			throw new ResponseStatusException(
					HttpStatus.UNPROCESSABLE_CONTENT, "Delegated admin assignments cannot target the master realm");
		}
		return realm;
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
