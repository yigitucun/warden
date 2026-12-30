package com.yigitucun.warden.admin.web;

import java.util.UUID;

import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.LIST_TAB_M2M;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TAB_APPLICATIONS;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TAB_M2M;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TARGET_ORG;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.redirectToOrgTab;

@Controller
@RequestMapping("/admin/realms/{realm}/organizations")
public class AdminOrganizationApplicationController {

	private final AdminOrganizationWebSupport support;
	private final OrganizationService organizationService;
	private final WardenLocalizer localizer;

	public AdminOrganizationApplicationController(
			AdminOrganizationWebSupport support,
			OrganizationService organizationService,
			WardenLocalizer localizer
	) {
		this.support = support;
		this.organizationService = organizationService;
		this.localizer = localizer;
	}

	// --- Top-level Any-Org M2M ---

	@PostMapping("/m2m-any/{clientId}")
	public String updateAnyOrgM2m(
			@PathVariable("realm") String realmName,
			@PathVariable("clientId") UUID clientId,
			@RequestParam(name = "allowAnyOrgM2m", defaultValue = "false") boolean allowAnyOrgM2m,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		try {
			OAuth2Client updated = this.organizationService.updateAnyOrgM2m(realm.id(), clientId, allowAnyOrgM2m);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ANY_ORGANIZATION_M2M_ACCESS_UPDATED,
					"CLIENT",
					updated.id().toString(),
					request,
					updated.clientId() + " allowAnyOrgM2m=" + updated.allowAnyOrgM2m()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text(
							updated.allowAnyOrgM2m()
									? "admin.organizations.m2mAny.status.enabled"
									: "admin.organizations.m2mAny.status.disabled",
							updated.clientName()
					));
		}
		catch (OAuth2ClientNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not found: " + clientId, ex);
		}
		catch (IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return "redirect:/admin/realms/" + realm.name() + "/organizations?tab=" + LIST_TAB_M2M;
	}

	// --- Tab 7: Applications ---

	@PostMapping("/{orgId}/applications/policy")
	public String updateApplicationPolicy(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "thirdPartyAccessPolicy", defaultValue = "BLOCK") String thirdPartyAccessPolicyRaw,
			@RequestParam(name = "perAppAccessEnabled", defaultValue = "false") boolean perAppAccessEnabled,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			ThirdPartyAccessPolicy policy = ThirdPartyAccessPolicy.parse(thirdPartyAccessPolicyRaw);
			Organization updated = this.organizationService.updateApplicationPolicy(
					realm.id(), org.id(), policy, perAppAccessEnabled);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_APPLICATION_POLICY_UPDATED,
					TARGET_ORG,
					updated.id().toString(),
					request,
					"org=" + updated.publicId() + " thirdParty=" + policy.name() + " perApp=" + perAppAccessEnabled
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.applications.status.policyUpdated"));
		}
		catch (IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_APPLICATIONS);
	}

	@PostMapping("/{orgId}/applications")
	public String addApplication(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "clientId") UUID clientId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			this.organizationService.addApplication(realm.id(), org.id(), clientId);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_APPLICATION_ADDED,
					TARGET_ORG,
					org.id().toString(),
					request,
					"org=" + org.publicId() + " clientUuid=" + clientId
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.applications.status.added"));
		}
		catch (OAuth2ClientNotFoundException | OrganizationValidationException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_APPLICATIONS);
	}

	@PostMapping("/{orgId}/applications/{clientId}/delete")
	public String removeApplication(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("clientId") UUID clientId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		if (this.organizationService.removeApplication(realm.id(), org.id(), clientId)) {
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_APPLICATION_REMOVED,
					TARGET_ORG,
					org.id().toString(),
					request,
					"org=" + org.publicId() + " clientUuid=" + clientId
			);
		}
		redirectAttributes.addFlashAttribute("statusMessage",
				this.localizer.text("admin.organizations.applications.status.removed"));
		return redirectToOrgTab(realm, org, TAB_APPLICATIONS);
	}

	// --- Tab 9: Machine-To-Machine Access ---

	@PostMapping("/{orgId}/m2m")
	public String grantM2mAccess(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "clientId") UUID clientId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OAuth2Client client = this.organizationService.grantM2mAccess(realm.id(), org.id(), clientId);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_M2M_ACCESS_GRANTED,
					TARGET_ORG,
					org.id().toString(),
					request,
					"org=" + org.publicId() + " client=" + client.clientId()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.m2m.status.granted", client.clientName()));
		}
		catch (OAuth2ClientNotFoundException | OrganizationValidationException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_M2M);
	}

	@PostMapping("/{orgId}/m2m/{clientId}/delete")
	public String revokeM2mAccess(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("clientId") UUID clientId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		if (this.organizationService.revokeM2mAccess(realm.id(), org.id(), clientId)) {
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_M2M_ACCESS_REVOKED,
					TARGET_ORG,
					org.id().toString(),
					request,
					"org=" + org.publicId() + " clientUuid=" + clientId
			);
		}
		redirectAttributes.addFlashAttribute("statusMessage",
				this.localizer.text("admin.organizations.m2m.status.revoked"));
		return redirectToOrgTab(realm, org, TAB_M2M);
	}

}
