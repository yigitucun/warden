package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderNotFoundException;
import com.yigitucun.warden.invitation.application.InvitationPage;
import com.yigitucun.warden.invitation.application.InvitationRequest;
import com.yigitucun.warden.invitation.application.InvitationResendCooldownException;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationConflictException;
import com.yigitucun.warden.invitation.application.UserInvitationNotFoundException;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import com.yigitucun.warden.organization.application.OrganizationAlreadyExistsException;
import com.yigitucun.warden.organization.application.OrganizationApplicationsView;
import com.yigitucun.warden.organization.application.OrganizationConnectionsView;
import com.yigitucun.warden.organization.application.OrganizationConnectionsView.OrganizationIdpConnectionView;
import com.yigitucun.warden.organization.application.OrganizationDomainConflictException;
import com.yigitucun.warden.organization.application.OrganizationDomainNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationDomainService;
import com.yigitucun.warden.organization.application.OrganizationGroupView;
import com.yigitucun.warden.organization.application.OrganizationM2mView;
import com.yigitucun.warden.organization.application.OrganizationMemberCandidateResult;
import com.yigitucun.warden.organization.application.OrganizationMemberPage;
import com.yigitucun.warden.organization.application.OrganizationMemberView;
import com.yigitucun.warden.organization.application.OrganizationNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationRoleAlreadyExistsException;
import com.yigitucun.warden.organization.application.OrganizationRoleNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationRoleSummary;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationMetadataEntry;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserNotFoundException;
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
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/organizations")
public class AdminOrganizationController {

	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String TARGET_ORG = "ORGANIZATION";
	private static final String TARGET_ORG_ROLE = "ORGANIZATION_ROLE";
	private static final String TARGET_ORG_CONNECTION = "ORGANIZATION_CONNECTION";

	private static final String LIST_TAB_ORGANIZATIONS = "organizations";
	private static final String LIST_TAB_M2M = "m2m";

	private static final String TAB_OVERVIEW = "overview";
	private static final String TAB_MEMBERS = "members";
	private static final String TAB_GROUPS = "groups";
	private static final String TAB_ROLES = "roles";
	private static final String TAB_INVITATIONS = "invitations";
	private static final String TAB_CONNECTIONS = "connections";
	private static final String TAB_APPLICATIONS = "applications";
	private static final String TAB_DOMAINS = "domains";
	private static final String TAB_M2M = "m2m";

	private final RealmService realmService;
	private final OrganizationService organizationService;
	private final OrganizationDomainService domainService;
	private final UserInvitationService invitationService;
	private final OAuth2ClientService clientService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminOrganizationController(
			RealmService realmService,
			OrganizationService organizationService,
			OrganizationDomainService domainService,
			UserInvitationService invitationService,
			OAuth2ClientService clientService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.organizationService = organizationService;
		this.domainService = domainService;
		this.invitationService = invitationService;
		this.clientService = clientService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	// --- Top-level List & Any-Org M2M ---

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
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("organizations", realm.name(), authentication, csrfToken);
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

	@PostMapping("/m2m-any/{clientId}")
	public String updateAnyOrgM2m(
			@PathVariable("realm") String realmName,
			@PathVariable("clientId") UUID clientId,
			@RequestParam(name = "allowAnyOrgM2m", defaultValue = "false") boolean allowAnyOrgM2m,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		try {
			OAuth2Client updated = this.organizationService.updateAnyOrgM2m(realm.id(), clientId, allowAnyOrgM2m);
			this.auditLogService.recordForActor(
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

	// --- Create ---

	@GetMapping("/new")
	public String createForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("organizations", realm.name(), authentication, csrfToken);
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
		Realm realm = getRealmOrNotFound(realmName);
		try {
			Organization created = this.organizationService.create(realm.id(), name, displayName);
			this.auditLogService.recordForActor(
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		String activeTab = normalizeTab(tab);
		populateDetailModel(model, realm, org, activeTab, query, page, size, authentication, csrfToken);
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			Organization updated = this.organizationService.updateBasicInfo(realm.id(), org.id(), name, displayName);
			this.auditLogService.recordForActor(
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			Organization updated = this.organizationService.updateBranding(
					realm.id(), org.id(), logoUrl, primaryColor, pageBackgroundColor);
			this.auditLogService.recordForActor(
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			this.organizationService.upsertMetadata(realm.id(), org.id(), metaKey, metaValue);
			this.auditLogService.recordForActor(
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			if (this.organizationService.deleteMetadata(realm.id(), org.id(), metaKey)) {
				this.auditLogService.recordForActor(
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		this.organizationService.delete(realm.id(), org.id());
		this.auditLogService.recordForActor(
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

	// --- Tab 2: Members ---

	@GetMapping("/{orgId}/members/candidates")
	public String memberCandidates(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "q", defaultValue = "") String query,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		OrganizationMemberCandidateResult result = this.organizationService.searchMemberCandidates(
				realm.id(), org.id(), query, OrganizationService.DEFAULT_CANDIDATE_LIMIT);
		model.addAttribute("realm", realm);
		model.addAttribute("organization", org);
		model.addAttribute("candidates", result.items());
		model.addAttribute("hasMoreCandidates", result.hasMore());
		model.addAttribute("candidateLimit", OrganizationService.DEFAULT_CANDIDATE_LIMIT);
		model.addAttribute("candidateQuery", query != null ? query.trim() : "");
		return "pages/admin/organizations/memberCandidates";
	}

	@PostMapping("/{orgId}/members")
	public String addMembers(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "userId", required = false) UUID singleUserId,
			@RequestParam(name = "userIds", required = false) List<UUID> userIds,
			@RequestParam(name = "roleIds", required = false) List<UUID> roleIds,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		Set<UUID> targets = new LinkedHashSet<>();
		if (singleUserId != null) {
			targets.add(singleUserId);
		}
		if (userIds != null) {
			for (UUID uid : userIds) {
				if (uid != null) {
					targets.add(uid);
				}
			}
		}
		if (targets.isEmpty()) {
			redirectAttributes.addFlashAttribute("errorMessage",
					this.localizer.text("admin.organizations.members.error.selectUser"));
			return redirectToOrgTab(realm, org, TAB_MEMBERS);
		}

		List<UUID> cleanRoleIds = cleanUuidList(roleIds);
		try {
			int added = 0;
			for (UUID userId : targets) {
				OrganizationMemberView view = this.organizationService.addMember(realm.id(), org.id(), userId, cleanRoleIds);
				this.auditLogService.recordForActor(
						realm.id(),
						authentication,
						AuditAction.ORGANIZATION_MEMBER_ADDED,
						TARGET_ORG,
						org.id().toString(),
						request,
						"org=" + org.publicId() + " user=" + view.user().username()
				);
				added++;
			}
			redirectAttributes.addFlashAttribute("statusMessage",
					added == 1
							? this.localizer.text("admin.organizations.members.status.addedSingle")
							: this.localizer.text("admin.organizations.members.status.addedMultiple", added));
		}
		catch (UserNotFoundException | OrganizationRoleNotFoundException | OrganizationValidationException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_MEMBERS);
	}

	@PostMapping("/{orgId}/members/{userId}/roles")
	public String updateMemberRoles(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("userId") UUID userId,
			@RequestParam(name = "roleIds", required = false) List<UUID> roleIds,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationMemberView updated = this.organizationService.setMemberRoles(
					realm.id(), org.id(), userId, cleanUuidList(roleIds));
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_MEMBER_ROLES_UPDATED,
					TARGET_ORG,
					org.id().toString(),
					request,
					"org=" + org.publicId() + " user=" + updated.user().username()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.members.status.rolesUpdated", updated.user().username()));
		}
		catch (UserNotFoundException | OrganizationRoleNotFoundException | OrganizationValidationException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_MEMBERS);
	}

	@PostMapping("/{orgId}/members/{userId}/delete")
	public String removeMember(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("userId") UUID userId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		if (this.organizationService.removeMember(realm.id(), org.id(), userId)) {
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_MEMBER_REMOVED,
					TARGET_ORG,
					org.id().toString(),
					request,
					"org=" + org.publicId() + " userId=" + userId
			);
		}
		redirectAttributes.addFlashAttribute("statusMessage",
				this.localizer.text("admin.organizations.members.status.removed"));
		return redirectToOrgTab(realm, org, TAB_MEMBERS);
	}

	// --- Tab 3: Groups ---

	@PostMapping("/{orgId}/groups")
	public String linkGroup(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "groupId") UUID groupId,
			@RequestParam(name = "roleIds", required = false) List<UUID> roleIds,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationGroupView linked = this.organizationService.linkGroup(
					realm.id(), org.id(), groupId, cleanUuidList(roleIds));
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_GROUP_LINKED,
					TARGET_ORG,
					org.id().toString(),
					request,
					"org=" + org.publicId() + " group=" + linked.group().name()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.groups.status.linked", linked.group().name()));
		}
		catch (GroupNotFoundException | OrganizationRoleNotFoundException | OrganizationValidationException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_GROUPS);
	}

	@PostMapping("/{orgId}/groups/{groupId}/roles")
	public String updateGroupRoles(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("groupId") UUID groupId,
			@RequestParam(name = "roleIds", required = false) List<UUID> roleIds,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationGroupView updated = this.organizationService.setGroupRoles(
					realm.id(), org.id(), groupId, cleanUuidList(roleIds));
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_GROUP_ROLES_UPDATED,
					TARGET_ORG,
					org.id().toString(),
					request,
					"org=" + org.publicId() + " group=" + updated.group().name()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.groups.status.rolesUpdated", updated.group().name()));
		}
		catch (GroupNotFoundException | OrganizationRoleNotFoundException | OrganizationValidationException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_GROUPS);
	}

	@PostMapping("/{orgId}/groups/{groupId}/delete")
	public String unlinkGroup(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("groupId") UUID groupId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		if (this.organizationService.unlinkGroup(realm.id(), org.id(), groupId)) {
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_GROUP_UNLINKED,
					TARGET_ORG,
					org.id().toString(),
					request,
					"org=" + org.publicId() + " groupId=" + groupId
			);
		}
		redirectAttributes.addFlashAttribute("statusMessage",
				this.localizer.text("admin.organizations.groups.status.unlinked"));
		return redirectToOrgTab(realm, org, TAB_GROUPS);
	}

	// --- Tab 4: Roles ---

	@PostMapping("/{orgId}/roles")
	public String createRole(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "description", defaultValue = "") String description,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationRole role = this.organizationService.createRole(realm.id(), org.id(), name, description);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_ROLE_CREATED,
					TARGET_ORG_ROLE,
					role.id().toString(),
					request,
					"org=" + org.publicId() + " role=" + role.name()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.roles.status.created", role.name()));
		}
		catch (OrganizationRoleAlreadyExistsException | OrganizationValidationException | IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_ROLES);
	}

	@PostMapping("/{orgId}/roles/{roleId}")
	public String updateRole(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("roleId") UUID roleId,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "description", defaultValue = "") String description,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationRole role = this.organizationService.updateRole(realm.id(), org.id(), roleId, name, description);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_ROLE_UPDATED,
					TARGET_ORG_ROLE,
					role.id().toString(),
					request,
					"org=" + org.publicId() + " role=" + role.name()
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.roles.status.updated", role.name()));
		}
		catch (OrganizationRoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (OrganizationRoleAlreadyExistsException | OrganizationValidationException | IllegalArgumentException ex) {
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
		}
		return redirectToOrgTab(realm, org, TAB_ROLES);
	}

	@PostMapping("/{orgId}/roles/{roleId}/delete")
	public String deleteRole(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("roleId") UUID roleId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			this.organizationService.deleteRole(realm.id(), org.id(), roleId);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.ORGANIZATION_ROLE_DELETED,
					TARGET_ORG_ROLE,
					roleId.toString(),
					request,
					"org=" + org.publicId() + " roleId=" + roleId
			);
			redirectAttributes.addFlashAttribute("statusMessage",
					this.localizer.text("admin.organizations.roles.status.deleted"));
		}
		catch (OrganizationRoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		return redirectToOrgTab(realm, org, TAB_ROLES);
	}

	// --- Tab 5: Invitations (audit recorded internally by UserInvitationService) ---

	@GetMapping("/{orgId}/invitations/new")
	public String inviteCreateForm(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		populateInviteCreateModel(
				model, realm, org, authentication, csrfToken,
				"", List.of(new OrgInviteRowInput("", "", "")), null);
		return "pages/admin/organizations/inviteCreate";
	}

	@PostMapping("/{orgId}/invitations")
	public String createInvitations(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "clientId", defaultValue = "") String clientId,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		String trimmedClientId = clientId.trim();
		String[] rawEmails = request.getParameterValues("emails");
		String[] rawConnectionKeys = request.getParameterValues("connectionKeys");
		String[] rawRoleIds = request.getParameterValues("orgRoleIds");
		List<OrgInviteRowInput> submittedRows = extractInviteRows(rawEmails, rawConnectionKeys, rawRoleIds);

		if (trimmedClientId.isEmpty()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateInviteCreateModel(model, realm, org, authentication, csrfToken, "", submittedRows,
					this.localizer.text("admin.organizations.invitations.error.applicationRequired"));
			return "pages/admin/organizations/inviteCreate";
		}
		if (submittedRows.isEmpty()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateInviteCreateModel(model, realm, org, authentication, csrfToken, trimmedClientId,
					List.of(new OrgInviteRowInput("", "", "")),
					this.localizer.text("admin.invitations.error.emailRequired"));
			return "pages/admin/organizations/inviteCreate";
		}
		if (submittedRows.size() > UserInvitationService.MAX_BATCH_SIZE) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateInviteCreateModel(model, realm, org, authentication, csrfToken, trimmedClientId,
					submittedRows.subList(0, UserInvitationService.MAX_BATCH_SIZE),
					this.localizer.text("admin.invitations.error.maxBatch", UserInvitationService.MAX_BATCH_SIZE));
			return "pages/admin/organizations/inviteCreate";
		}

		List<InvitationRequest> requests = new ArrayList<>(submittedRows.size());
		for (OrgInviteRowInput row : submittedRows) {
			List<UUID> orgRoleIds = parseOptionalUuid(row.orgRoleId());
			if (orgRoleIds == null) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				populateInviteCreateModel(model, realm, org, authentication, csrfToken, trimmedClientId, submittedRows,
						this.localizer.text("admin.invitations.error.invalidRole"));
				return "pages/admin/organizations/inviteCreate";
			}
			String connectionKey = row.connectionKey().isBlank() ? null : row.connectionKey().trim();
			requests.add(new InvitationRequest(row.email(), List.of(), connectionKey, orgRoleIds));
		}

		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = authentication != null ? authentication.getName() : null;

		try {
			List<IssuedUserInvitation> issued = this.invitationService.createOrgInvitationsBatch(
					realm,
					org.id(),
					requests,
					trimmedClientId,
					null,
					actorUserId,
					actorName,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			String statusMessage = issued.size() == 1
					? this.localizer.text("admin.invitations.status.sentSingle", issued.getFirst().invitation().email())
					: this.localizer.text("admin.invitations.status.sentBatch", issued.size());
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return redirectToOrgTab(realm, org, TAB_INVITATIONS);
		}
		catch (EmailDeliveryException ex) {
			response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
			populateInviteCreateModel(model, realm, org, authentication, csrfToken, trimmedClientId, submittedRows,
					resolveEmailDeliveryError(realm.id()));
			return "pages/admin/organizations/inviteCreate";
		}
		catch (UserInvitationConflictException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			populateInviteCreateModel(model, realm, org, authentication, csrfToken, trimmedClientId, submittedRows,
					ex.getMessage());
			return "pages/admin/organizations/inviteCreate";
		}
		catch (OrganizationRoleNotFoundException | OrganizationValidationException | IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateInviteCreateModel(model, realm, org, authentication, csrfToken, trimmedClientId, submittedRows,
					ex.getMessage());
			return "pages/admin/organizations/inviteCreate";
		}
	}

	@PostMapping("/{orgId}/invitations/{invitationId}/resend")
	public String resendInvitation(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("invitationId") UUID invitationId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = authentication != null ? authentication.getName() : null;
		boolean isHtmx = isHtmxRequest(hxRequest);

		try {
			IssuedUserInvitation resent = this.invitationService.resendOrgInvitation(
					realm, org.id(), invitationId, actorUserId, actorName,
					request.getRemoteAddr(), request.getHeader("User-Agent"));
			String message = this.localizer.text("admin.invitations.status.resent", resent.invitation().email());
			if (isHtmx) {
				WardenToastHeaders.addSuccess(response, message);
				populateInviteRowModel(model, realm, org, authentication, csrfToken, resent.invitation());
				return "pages/admin/organizations/invitationRow";
			}
			redirectAttributes.addFlashAttribute("statusMessage", message);
			return redirectToOrgTab(realm, org, TAB_INVITATIONS);
		}
		catch (UserInvitationNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (InvitationResendCooldownException ex) {
			String message = this.localizer.text("admin.invitations.error.resendCooldown", ex.getRetryAfterSeconds());
			if (isHtmx) {
				response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
				WardenToastHeaders.addToast(response, "warning", message, null);
				populateInviteRowModel(model, realm, org, authentication, csrfToken,
						this.invitationService.getByOrganizationAndId(realm.id(), org.id(), invitationId));
				return "pages/admin/organizations/invitationRow";
			}
			redirectAttributes.addFlashAttribute("errorMessage", message);
			return redirectToOrgTab(realm, org, TAB_INVITATIONS);
		}
		catch (EmailDeliveryException ex) {
			String message = resolveEmailDeliveryError(realm.id());
			if (isHtmx) {
				response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
				WardenToastHeaders.addToast(response, "error", message, null);
				populateInviteRowModel(model, realm, org, authentication, csrfToken,
						this.invitationService.getByOrganizationAndId(realm.id(), org.id(), invitationId));
				return "pages/admin/organizations/invitationRow";
			}
			redirectAttributes.addFlashAttribute("errorMessage", message);
			return redirectToOrgTab(realm, org, TAB_INVITATIONS);
		}
		catch (UserInvitationConflictException ex) {
			if (isHtmx) {
				response.setStatus(HttpStatus.CONFLICT.value());
				WardenToastHeaders.addToast(response, "error", ex.getMessage(), null);
				populateInviteRowModel(model, realm, org, authentication, csrfToken,
						this.invitationService.getByOrganizationAndId(realm.id(), org.id(), invitationId));
				return "pages/admin/organizations/invitationRow";
			}
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
			return redirectToOrgTab(realm, org, TAB_INVITATIONS);
		}
	}

	@PostMapping("/{orgId}/invitations/{invitationId}/revoke")
	public String revokeInvitation(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("invitationId") UUID invitationId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = authentication != null ? authentication.getName() : null;
		boolean isHtmx = isHtmxRequest(hxRequest);

		try {
			UserInvitationView revoked = this.invitationService.revokeOrgInvitation(
					realm, org.id(), invitationId, actorUserId, actorName,
					request.getRemoteAddr(), request.getHeader("User-Agent"));
			String message = this.localizer.text("admin.invitations.status.revoked", revoked.email());
			if (isHtmx) {
				WardenToastHeaders.addSuccess(response, message);
				populateInviteRowModel(model, realm, org, authentication, csrfToken, revoked);
				return "pages/admin/organizations/invitationRow";
			}
			redirectAttributes.addFlashAttribute("statusMessage", message);
			return redirectToOrgTab(realm, org, TAB_INVITATIONS);
		}
		catch (UserInvitationNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (UserInvitationConflictException ex) {
			if (isHtmx) {
				response.setStatus(HttpStatus.CONFLICT.value());
				WardenToastHeaders.addToast(response, "error", ex.getMessage(), null);
				populateInviteRowModel(model, realm, org, authentication, csrfToken,
						this.invitationService.getByOrganizationAndId(realm.id(), org.id(), invitationId));
				return "pages/admin/organizations/invitationRow";
			}
			redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
			return redirectToOrgTab(realm, org, TAB_INVITATIONS);
		}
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			ClientConnectionType type = ClientConnectionType.valueOf(connectionTypeRaw.trim().toUpperCase(Locale.ROOT));
			OrganizationConnection created = this.organizationService.addConnection(
					realm.id(), org.id(), type, type == ClientConnectionType.IDP ? idpId : null, enabled);
			this.auditLogService.recordForActor(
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
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errMsg = ex.messageKey() != null
					? this.localizer.text(ex.messageKey(), ex.messageArgs())
					: ex.getMessage();
			model.addAttribute("errorMessage", errMsg);
			populateDetailModel(model, realm, org, TAB_CONNECTIONS, "", 0,
					OrganizationService.DEFAULT_PAGE_SIZE, authentication, csrfToken);
			return "pages/admin/organizations/detail";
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationConnection updated = this.organizationService.setConnectionEnabled(
					realm.id(), org.id(), connectionId, enabled);
			this.auditLogService.recordForActor(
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
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errMsg = ex.messageKey() != null
					? this.localizer.text(ex.messageKey(), ex.messageArgs())
					: ex.getMessage();
			model.addAttribute("errorMessage", errMsg);
			populateDetailModel(model, realm, org, TAB_CONNECTIONS, "", 0,
					OrganizationService.DEFAULT_PAGE_SIZE, authentication, csrfToken);
			return "pages/admin/organizations/detail";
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			this.organizationService.removeConnection(realm.id(), org.id(), connectionId);
			this.auditLogService.recordForActor(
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			ThirdPartyAccessPolicy policy = ThirdPartyAccessPolicy.parse(thirdPartyAccessPolicyRaw);
			Organization updated = this.organizationService.updateApplicationPolicy(
					realm.id(), org.id(), policy, perAppAccessEnabled);
			this.auditLogService.recordForActor(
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			this.organizationService.addApplication(realm.id(), org.id(), clientId);
			this.auditLogService.recordForActor(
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		if (this.organizationService.removeApplication(realm.id(), org.id(), clientId)) {
			this.auditLogService.recordForActor(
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OAuth2Client client = this.organizationService.grantM2mAccess(realm.id(), org.id(), clientId);
			this.auditLogService.recordForActor(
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
		Realm realm = getRealmOrNotFound(realmName);
		Organization org = getOrganizationOrNotFound(realm, orgIdentifier);
		if (this.organizationService.revokeM2mAccess(realm.id(), org.id(), clientId)) {
			this.auditLogService.recordForActor(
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

	// --- Model helpers ---

	private void populateDetailModel(
			Model model,
			Realm realm,
			Organization org,
			String activeTab,
			String query,
			int page,
			int size,
			Authentication authentication,
			CsrfToken csrfToken
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("organizations", realm.name(), authentication, csrfToken);
		String trimmedQuery = query != null ? query.trim() : "";

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("organization", org);
		model.addAttribute("activeTab", activeTab);
		model.addAttribute("searchQuery", trimmedQuery);

		// Defaults for unused tab model attributes (keeps detail.jte clean & safe)
		List<OrganizationMetadataEntry> metadata = List.of();
		OrganizationMemberPage memberPage = new OrganizationMemberPage(List.of(), 0, 25, 0, 0);
		List<OrganizationRole> orgRoles = List.of();
		List<OrganizationRoleSummary> roleSummaries = List.of();
		List<OrganizationGroupView> linkedGroups = List.of();
		List<Group> groupCandidates = List.of();
		InvitationPage invitationPage = new InvitationPage(List.of(), 0, 25, 0, 0);
		boolean emailProviderEnabled = false;
		boolean templateEnabled = false;
		OrganizationConnectionsView connectionsView = null;
		OrganizationApplicationsView applicationsView = null;
		List<OrganizationDomain> domains = List.of();
		OrganizationM2mView m2mView = null;

		switch (activeTab) {
			case TAB_OVERVIEW -> metadata = this.organizationService.findMetadata(realm.id(), org.id());
			case TAB_MEMBERS -> {
				memberPage = this.organizationService.findMembersPage(realm.id(), org.id(), trimmedQuery, page, size);
				orgRoles = this.organizationService.findRoles(realm.id(), org.id());
			}
			case TAB_GROUPS -> {
				linkedGroups = this.organizationService.findLinkedGroups(realm.id(), org.id());
				groupCandidates = this.organizationService.findGroupCandidates(realm.id(), org.id(), null, 50);
				orgRoles = this.organizationService.findRoles(realm.id(), org.id());
			}
			case TAB_ROLES -> roleSummaries = this.organizationService.findRoleSummaries(realm.id(), org.id());
			case TAB_INVITATIONS -> {
				invitationPage = this.invitationService.findPageByOrganization(realm.id(), org.id(), page, size);
				emailProviderEnabled = this.invitationService.isEmailProviderEnabled(realm.id());
				templateEnabled = this.invitationService.isInvitationTemplateEnabled(realm.id());
			}
			case TAB_CONNECTIONS -> connectionsView = this.organizationService.getConnectionsView(realm.id(), org.id());
			case TAB_APPLICATIONS -> applicationsView = this.organizationService.getApplicationsView(realm.id(), org.id());
			case TAB_DOMAINS -> domains = this.domainService.findAllByOrganization(realm.id(), org.id());
			case TAB_M2M -> m2mView = this.organizationService.findM2mClientsView(realm.id(), org.id());
			default -> metadata = this.organizationService.findMetadata(realm.id(), org.id());
		}

		model.addAttribute("metadata", metadata);
		model.addAttribute("memberPage", memberPage);
		model.addAttribute("orgRoles", orgRoles);
		model.addAttribute("roleSummaries", roleSummaries);
		model.addAttribute("linkedGroups", linkedGroups);
		model.addAttribute("groupCandidates", groupCandidates);
		model.addAttribute("invitationPage", invitationPage);
		model.addAttribute("emailProviderEnabled", emailProviderEnabled);
		model.addAttribute("templateEnabled", templateEnabled);
		model.addAttribute("connectionsView", connectionsView);
		model.addAttribute("applicationsView", applicationsView);
		model.addAttribute("domains", domains);
		model.addAttribute("m2mView", m2mView);
		if (!model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", null);
		}
		if (!model.containsAttribute("errorMessage")) {
			model.addAttribute("errorMessage", null);
		}
	}

	private void populateInviteCreateModel(
			Model model,
			Realm realm,
			Organization org,
			Authentication authentication,
			CsrfToken csrfToken,
			String selectedClientId,
			List<OrgInviteRowInput> rows,
			String errorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("organizations", realm.name(), authentication, csrfToken);
		List<OAuth2Client> allowedClients = this.clientService.findAllByRealm(realm.id()).stream()
				.filter(client -> this.organizationService.isApplicationAllowed(realm.id(), org.id(), client))
				.toList();
		List<OrganizationRole> orgRoles = this.organizationService.findRoles(realm.id(), org.id());
		List<OrgConnectionOption> connectionOptions = buildEnabledConnectionOptions(
				this.organizationService.getConnectionsView(realm.id(), org.id()));
		boolean emailProviderEnabled = this.invitationService.isEmailProviderEnabled(realm.id());
		boolean templateEnabled = this.invitationService.isInvitationTemplateEnabled(realm.id());

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("organization", org);
		model.addAttribute("clients", allowedClients);
		model.addAttribute("orgRoles", orgRoles);
		model.addAttribute("connectionOptions", connectionOptions);
		model.addAttribute("selectedClientId", selectedClientId);
		model.addAttribute("rows", rows.isEmpty() ? List.of(new OrgInviteRowInput("", "", "")) : rows);
		model.addAttribute("maxRows", UserInvitationService.MAX_BATCH_SIZE);
		model.addAttribute("emailProviderEnabled", emailProviderEnabled);
		model.addAttribute("templateEnabled", templateEnabled);
		model.addAttribute("errorMessage", errorMessage);
	}

	private void populateInviteRowModel(
			Model model,
			Realm realm,
			Organization org,
			Authentication authentication,
			CsrfToken csrfToken,
			UserInvitationView invitation
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("organizations", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("organization", org);
		model.addAttribute("invitation", invitation);
	}

	private List<OrgConnectionOption> buildEnabledConnectionOptions(OrganizationConnectionsView view) {
		List<OrgConnectionOption> options = new ArrayList<>();
		if (view.passwordEffectiveEnabled()) {
			options.add(new OrgConnectionOption(
					OrganizationConnection.KEY_PASSWORD,
					this.localizer.text("admin.organizations.connections.password.title")));
		}
		if (view.passkeyEffectiveEnabled()) {
			options.add(new OrgConnectionOption(
					OrganizationConnection.KEY_PASSKEY,
					this.localizer.text("admin.organizations.connections.passkey.title")));
		}
		for (OrganizationIdpConnectionView idp : view.identityProviders()) {
			if (idp.effectiveEnabled()) {
				options.add(new OrgConnectionOption(
						OrganizationConnection.keyForIdp(idp.identityProvider().id()),
						idp.identityProvider().displayName() + " (" + idp.identityProvider().alias() + ")"));
			}
		}
		return options;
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
		AdminLayoutModel layout = this.layoutSupport.createLayout("organizations", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("name", name);
		model.addAttribute("displayName", displayName);
		model.addAttribute("errorMessage", errorMessage);
		return "pages/admin/organizations/create";
	}

	private String resolveEmailDeliveryError(UUID realmId) {
		if (!this.invitationService.isEmailProviderEnabled(realmId)) {
			return this.localizer.text("admin.invitations.error.emailDisabled");
		}
		if (!this.invitationService.isInvitationTemplateEnabled(realmId)) {
			return this.localizer.text("admin.invitations.error.templateDisabled");
		}
		return this.localizer.text("admin.invitations.error.emailDeliveryFailed");
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private Organization getOrganizationOrNotFound(Realm realm, String orgIdentifier) {
		try {
			return this.organizationService.getByIdentifier(realm.id(), orgIdentifier);
		}
		catch (OrganizationNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found: " + orgIdentifier, ex);
		}
	}

	private static String redirectToOrgTab(Realm realm, Organization org, String tab) {
		return "redirect:/admin/realms/" + realm.name() + "/organizations/" + org.publicId() + "?tab=" + tab;
	}

	private static String normalizeTab(String raw) {
		if (raw == null || raw.isBlank()) {
			return TAB_OVERVIEW;
		}
		return switch (raw.trim().toLowerCase(Locale.ROOT)) {
			case TAB_MEMBERS -> TAB_MEMBERS;
			case TAB_GROUPS -> TAB_GROUPS;
			case TAB_ROLES -> TAB_ROLES;
			case TAB_INVITATIONS -> TAB_INVITATIONS;
			case TAB_CONNECTIONS -> TAB_CONNECTIONS;
			case TAB_APPLICATIONS -> TAB_APPLICATIONS;
			case TAB_DOMAINS -> TAB_DOMAINS;
			case TAB_M2M -> TAB_M2M;
			default -> TAB_OVERVIEW;
		};
	}

	private static List<UUID> cleanUuidList(List<UUID> raw) {
		if (raw == null || raw.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<UUID> unique = new LinkedHashSet<>();
		for (UUID id : raw) {
			if (id != null) {
				unique.add(id);
			}
		}
		return List.copyOf(unique);
	}

	private static List<OrgInviteRowInput> extractInviteRows(
			String[] rawEmails,
			String[] rawConnectionKeys,
			String[] rawRoleIds
	) {
		if (rawEmails == null || rawEmails.length == 0) {
			return List.of();
		}
		List<OrgInviteRowInput> result = new ArrayList<>();
		for (int i = 0; i < rawEmails.length; i++) {
			String email = rawEmails[i] != null ? rawEmails[i].trim() : "";
			String connectionKey = (rawConnectionKeys != null && i < rawConnectionKeys.length && rawConnectionKeys[i] != null)
					? rawConnectionKeys[i].trim()
					: "";
			String roleId = (rawRoleIds != null && i < rawRoleIds.length && rawRoleIds[i] != null)
					? rawRoleIds[i].trim()
					: "";
			if (!email.isEmpty()) {
				result.add(new OrgInviteRowInput(email, connectionKey, roleId));
			}
		}
		return result;
	}

	private static List<UUID> parseOptionalUuid(String raw) {
		if (raw == null || raw.isBlank()) {
			return List.of();
		}
		try {
			return List.of(UUID.fromString(raw.trim()));
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	private static UUID resolveActorUserId(Authentication authentication) {
		if (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return userDetails.getUserId();
		}
		return null;
	}

	private static String actorName(Authentication authentication) {
		return authentication != null ? authentication.getName() : null;
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

	public record OrgInviteRowInput(String email, String connectionKey, String orgRoleId) {
	}

	public record OrgConnectionOption(String key, String label) {
	}

}
