package com.yigitucun.warden.admin.web;

import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.organization.application.OrganizationAlreadyExistsException;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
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
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.LIST_TAB_M2M;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.LIST_TAB_ORGANIZATIONS;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TAB_OVERVIEW;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TARGET_ORG;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.normalizeTab;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.redirectToOrgTab;

@Controller
@RequestMapping("/admin/realms/{realm}/organizations")
public class AdminOrganizationController {

	private final AdminOrganizationWebSupport support;
	private final OrganizationService organizationService;
	private final WardenLocalizer localizer;

	public AdminOrganizationController(
			AdminOrganizationWebSupport support,
			OrganizationService organizationService,
			WardenLocalizer localizer
	) {
		this.support = support;
		this.organizationService = organizationService;
		this.localizer = localizer;
	}

	// --- Top-level List ---

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "tab", defaultValue = LIST_TAB_ORGANIZATIONS) String tab,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.support.createOrganizationsLayout(realm, authentication, csrfToken);
		String activeTab = LIST_TAB_M2M.equalsIgnoreCase(tab) ? LIST_TAB_M2M : LIST_TAB_ORGANIZATIONS;
		String trimmedQuery = query != null ? query.trim() : "";

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("activeTab", activeTab);
		model.addAttribute("searchQuery", trimmedQuery);
		model.addAttribute("organizationPage", this.organizationService.findSummariesPage(realm.id(), trimmedQuery, page, size));
		model.addAttribute("m2mClients", this.organizationService.findM2mClientsByRealm(realm.id()));
		if (!model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", null);
		}
		if (!model.containsAttribute("errorMessage")) {
			model.addAttribute("errorMessage", null);
		}
		return "pages/admin/organizations/list";
	}

	// --- Create ---

	@GetMapping("/new")
	public String createForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.support.createOrganizationsLayout(realm, authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("name", "");
		model.addAttribute("displayName", "");
		model.addAttribute("errorMessage", null);
		return "pages/admin/organizations/create";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "displayName", defaultValue = "") String displayName,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		try {
			Organization created = this.organizationService.create(realm.id(), name, displayName);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_CREATED,
					TARGET_ORG,
					created.id().toString(),
					request,
					"org=" + created.publicId() + " name=" + created.name()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.status.created", created.displayName()));
			return "redirect:/admin/realms/" + realm.name() + "/organizations/" + created.publicId();
		}
		catch (OrganizationAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			return renderCreateError(model, realm, authentication, csrfToken, name, displayName, ex.getMessage());
		}
		catch (OrganizationValidationException | IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			return renderCreateError(model, realm, authentication, csrfToken, name, displayName, ex.getMessage());
		}
	}

	// --- Detail (9 Tabs) ---

	@GetMapping("/{orgId}")
	public String detail(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "tab", defaultValue = TAB_OVERVIEW) String tab,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		String activeTab = normalizeTab(tab);
		this.support.populateDetailModel(model, realm, org, activeTab, query, page, size, authentication, csrfToken);
		return "pages/admin/organizations/detail";
	}

	// --- Tab 1: Overview ---

	@PostMapping("/{orgId}/basic")
	public String updateBasicInfo(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "displayName", defaultValue = "") String displayName,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			Organization updated = this.organizationService.updateBasicInfo(realm.id(), org.id(), name, displayName);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_UPDATED,
					TARGET_ORG,
					updated.id().toString(),
					request,
					"org=" + updated.publicId() + " name=" + updated.name()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.status.updated"));
		}
		catch (OrganizationAlreadyExistsException | OrganizationValidationException | IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_OVERVIEW);
	}

	@PostMapping("/{orgId}/branding")
	public String updateBranding(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "logoUrl", defaultValue = "") String logoUrl,
			@RequestParam(name = "primaryColor", defaultValue = "") String primaryColor,
			@RequestParam(name = "pageBackgroundColor", defaultValue = "") String pageBackgroundColor,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			Organization updated = this.organizationService.updateBranding(
					realm.id(), org.id(), logoUrl, primaryColor, pageBackgroundColor);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_BRANDING_UPDATED,
					TARGET_ORG,
					updated.id().toString(),
					request,
					"org=" + updated.publicId()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.status.brandingUpdated"));
		}
		catch (OrganizationValidationException | IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_OVERVIEW);
	}

	@PostMapping("/{orgId}/metadata")
	public String upsertMetadata(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "metaKey", defaultValue = "") String metaKey,
			@RequestParam(name = "metaValue", defaultValue = "") String metaValue,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			this.organizationService.upsertMetadata(realm.id(), org.id(), metaKey, metaValue);
			this.support.recordAudit(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_METADATA_UPDATED,
					TARGET_ORG,
					org.id().toString(),
					request,
					"org=" + org.publicId() + " key=" + metaKey.trim()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.status.metadataSaved"));
		}
		catch (OrganizationValidationException | IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_OVERVIEW);
	}

	@PostMapping("/{orgId}/metadata/delete")
	public String deleteMetadata(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "metaKey", defaultValue = "") String metaKey,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			if (this.organizationService.deleteMetadata(realm.id(), org.id(), metaKey)) {
				this.support.recordAudit(
						realm.id(),
						authentication,
						AuditAction.ORGANIZATION_METADATA_UPDATED,
						TARGET_ORG,
						org.id().toString(),
						request,
						"org=" + org.publicId() + " deletedKey=" + metaKey.trim()
				);
			}
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.status.metadataDeleted"));
		}
		catch (OrganizationValidationException | IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_OVERVIEW);
	}

	@PostMapping("/{orgId}/delete")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		this.organizationService.delete(realm.id(), org.id());
		this.support.recordAudit(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_DELETED,
				TARGET_ORG,
				org.id().toString(),
				request,
				"org=" + org.publicId() + " name=" + org.name()
		);
		redirectAttributes.addFlashAttribute("statusMessage",
				this.localizer.text("admin.organizations.status.deleted", org.displayName()));
		return "redirect:/admin/realms/" + realm.name() + "/organizations";
	}

	private String renderCreateError(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			String name,
			String displayName,
			String errorMessage
	) {
		AdminLayoutModel layout = this.support.createOrganizationsLayout(realm, authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("name", name);
		model.addAttribute("displayName", displayName);
		model.addAttribute("errorMessage", errorMessage);
		return "pages/admin/organizations/create";
	}

	public record OrgInviteRowInput(String email, String connectionKey, String orgRoleId) {
	}

	public record OrgConnectionOption(String key, String label) {
	}

}
