package com.yigitucun.warden.admin.web;

import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.idp.application.IdentityProviderNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationDomainConflictException;
import com.yigitucun.warden.organization.application.OrganizationDomainNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationDomainService;
import com.yigitucun.warden.organization.application.OrganizationNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TAB_CONNECTIONS;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TAB_DOMAINS;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TARGET_ORG_CONNECTION;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.actorName;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.redirectToOrgTab;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.resolveActorUserId;

@Controller
@RequestMapping("/admin/realms/{realm}/organizations")
public class AdminOrganizationDomainController {

	private final AdminOrganizationWebSupport support;
	private final OrganizationService organizationService;
	private final OrganizationDomainService domainService;
	private final WardenLocalizer localizer;

	public AdminOrganizationDomainController(
			AdminOrganizationWebSupport support,
			OrganizationService organizationService,
			OrganizationDomainService domainService,
			WardenLocalizer localizer
	) {
		this.support = support;
		this.organizationService = organizationService;
		this.domainService = domainService;
		this.localizer = localizer;
	}

	// --- Tab 6: Connections ---

	@PostMapping("/{orgId}/connections")
	public String addConnection(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "connectionType") String connectionTypeRaw,
			@RequestParam(name = "idpId", required = false) UUID idpId,
			@RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			ClientConnectionType type = ClientConnectionType.valueOf(connectionTypeRaw.trim().toUpperCase(Locale.ROOT));
			OrganizationConnection created = this.organizationService.addConnection(
					realm.id(), org.id(), type, type == ClientConnectionType.IDP ? idpId : null, enabled);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_CONNECTION_ADDED,
					TARGET_ORG_CONNECTION,
					created.id().toString(),
					request,
					"org=" + org.publicId() + " connection=" + created.connectionKey() + " enabled=" + created.enabled()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.connections.status.added"));
		}
		catch (OrganizationValidationException ex) {
			return renderConnectionValidationError(model, response, realm, org, ex, authentication, csrfToken);
		}
		catch (IdentityProviderNotFoundException | IllegalArgumentException | IllegalStateException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_CONNECTIONS);
	}

	@PostMapping("/{orgId}/connections/{connectionId}/toggle")
	public String toggleConnection(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("connectionId") UUID connectionId,
			@RequestParam(name = "enabled", defaultValue = "false") boolean enabled,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationConnection updated = this.organizationService.setConnectionEnabled(
					realm.id(), org.id(), connectionId, enabled);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_CONNECTION_TOGGLED,
					TARGET_ORG_CONNECTION,
					updated.id().toString(),
					request,
					"org=" + org.publicId() + " connection=" + updated.connectionKey() + " enabled=" + updated.enabled()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text(updated.enabled()
							? "admin.organizations.connections.status.enabled"
							: "admin.organizations.connections.status.disabled"));
		}
		catch (OrganizationValidationException ex) {
			return renderConnectionValidationError(model, response, realm, org, ex, authentication, csrfToken);
		}
		catch (OrganizationNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		return redirectToOrgTab(realm, org, TAB_CONNECTIONS);
	}

	@PostMapping("/{orgId}/connections/{connectionId}/delete")
	public String removeConnection(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("connectionId") UUID connectionId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			this.organizationService.removeConnection(realm.id(), org.id(), connectionId);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_CONNECTION_REMOVED,
					TARGET_ORG_CONNECTION,
					connectionId.toString(),
					request,
					"org=" + org.publicId() + " connectionId=" + connectionId
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.connections.status.removed"));
		}
		catch (OrganizationNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		return redirectToOrgTab(realm, org, TAB_CONNECTIONS);
	}

	// --- Tab 8: Domains (audit recorded internally by OrganizationDomainService) ---

	@PostMapping("/{orgId}/domains")
	public String addDomain(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "domain", defaultValue = "") String domain,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationDomain added = this.domainService.addDomain(
					realm.id(),
					org.id(),
					domain,
					resolveActorUserId(authentication),
					actorName(authentication),
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.domains.status.added", added.domain()));
		}
		catch (OrganizationDomainConflictException | OrganizationValidationException | IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_DOMAINS);
	}

	@PostMapping("/{orgId}/domains/{domainId}/verify")
	public String verifyDomain(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("domainId") UUID domainId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationDomain result = this.domainService.verifyDomain(
					realm.id(),
					org.id(),
					domainId,
					resolveActorUserId(authentication),
					actorName(authentication),
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			if (result.isVerified()) {
				redirectAttributes.addFlashAttribute("statusMessage",
						this.localizer.text("admin.organizations.domains.status.verified", result.domain()));
			}
			else {
				redirectAttributes.addFlashAttribute("errorMessage",
						this.localizer.text("admin.organizations.domains.error.verificationFailed", result.domain()));
			}
		}
		catch (OrganizationDomainNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (OrganizationDomainConflictException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_DOMAINS);
	}

	@PostMapping("/{orgId}/domains/{domainId}/discovery")
	public String toggleDomainDiscovery(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("domainId") UUID domainId,
			@RequestParam(name = "discoveryEnabled", defaultValue = "false") boolean discoveryEnabled,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationDomain updated = this.domainService.setDiscoveryEnabled(
					realm.id(),
					org.id(),
					domainId,
					discoveryEnabled,
					resolveActorUserId(authentication),
					actorName(authentication),
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text(
							updated.discoveryEnabled()
									? "admin.organizations.domains.status.discoveryEnabled"
									: "admin.organizations.domains.status.discoveryDisabled",
							updated.domain()
					));
		}
		catch (OrganizationDomainNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (OrganizationValidationException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_DOMAINS);
	}

	@PostMapping("/{orgId}/domains/{domainId}/delete")
	public String deleteDomain(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("domainId") UUID domainId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			this.domainService.deleteDomain(
					realm.id(),
					org.id(),
					domainId,
					resolveActorUserId(authentication),
					actorName(authentication),
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.domains.status.deleted"));
		}
		catch (OrganizationDomainNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		return redirectToOrgTab(realm, org, TAB_DOMAINS);
	}

	private String renderConnectionValidationError(
			Model model,
			HttpServletResponse response,
			Realm realm,
			Organization org,
			OrganizationValidationException ex,
			Authentication authentication,
			CsrfToken csrfToken
	) {
		response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
		String errMsg = ex.messageKey() != null
				? this.localizer.text(ex.messageKey(), ex.messageArgs())
				: ex.getMessage();
		model.addAttribute("errorMessage", errMsg);
		this.support.populateDetailModel(model, realm, org, TAB_CONNECTIONS, "", 0,
				OrganizationService.DEFAULT_PAGE_SIZE, authentication, csrfToken);
		return "pages/admin/organizations/detail";
	}

}
