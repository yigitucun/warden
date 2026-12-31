package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.invitation.application.InvitationPage;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.organization.application.OrganizationApplicationsView;
import com.yigitucun.warden.organization.application.OrganizationConnectionsView;
import com.yigitucun.warden.organization.application.OrganizationDomainService;
import com.yigitucun.warden.organization.application.OrganizationGroupView;
import com.yigitucun.warden.organization.application.OrganizationM2mView;
import com.yigitucun.warden.organization.application.OrganizationMemberPage;
import com.yigitucun.warden.organization.application.OrganizationNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationRoleSummary;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationMetadataEntry;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.application.ScimTokenService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Component;
import org.springframework.ui.Model;
import org.springframework.web.server.ResponseStatusException;

@Component
class AdminOrganizationWebSupport {

	static final String HX_REQUEST_HEADER = "HX-Request";
	static final String TARGET_ORG = "ORGANIZATION";
	static final String TARGET_ORG_ROLE = "ORGANIZATION_ROLE";
	static final String TARGET_ORG_CONNECTION = "ORGANIZATION_CONNECTION";

	static final String LIST_TAB_ORGANIZATIONS = "organizations";
	static final String LIST_TAB_M2M = "m2m";

	static final String TAB_OVERVIEW = "overview";
	static final String TAB_MEMBERS = "members";
	static final String TAB_GROUPS = "groups";
	static final String TAB_ROLES = "roles";
	static final String TAB_INVITATIONS = "invitations";
	static final String TAB_CONNECTIONS = "connections";
	static final String TAB_APPLICATIONS = "applications";
	static final String TAB_DOMAINS = "domains";
	static final String TAB_M2M = "m2m";

	private final RealmService realmService;
	private final OrganizationService organizationService;
	private final OrganizationDomainService domainService;
	private final UserInvitationService invitationService;
	private final ScimTokenService scimTokenService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;

	AdminOrganizationWebSupport(
			RealmService realmService,
			OrganizationService organizationService,
			OrganizationDomainService domainService,
			UserInvitationService invitationService,
			ScimTokenService scimTokenService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport
	) {
		this.realmService = realmService;
		this.organizationService = organizationService;
		this.domainService = domainService;
		this.invitationService = invitationService;
		this.scimTokenService = scimTokenService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
	}

	Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	Organization getOrganizationOrNotFound(Realm realm, String orgIdentifier) {
		try {
			return this.organizationService.getByIdentifier(realm.id(), orgIdentifier);
		}
		catch (OrganizationNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found: " + orgIdentifier, ex);
		}
	}

	AdminLayoutModel createOrganizationsLayout(Realm realm, Authentication authentication, CsrfToken csrfToken) {
		return this.layoutSupport.createLayout("organizations", realm.name(), authentication, csrfToken);
	}

	void recordAudit(
			UUID realmId,
			Authentication authentication,
			AuditAction action,
			String targetType,
			String targetId,
			HttpServletRequest request,
			String details
	) {
		this.auditLogService.recordForActor(realmId, authentication, action, targetType, targetId, request, details);
	}

	void populateDetailModel(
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
		AdminLayoutModel layout = createOrganizationsLayout(realm, authentication, csrfToken);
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
		Instant now = Instant.now();
		long activeOrgScimTokenCount = layout.canEditActiveRealm()
				? this.scimTokenService.listByRealmAndOrganization(realm.id(), org.id()).stream()
						.filter(token -> token.isActive(now))
						.count()
				: 0L;
		model.addAttribute("activeOrgScimTokenCount", activeOrgScimTokenCount);
		if (!model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", null);
		}
		if (!model.containsAttribute("errorMessage")) {
			model.addAttribute("errorMessage", null);
		}
	}

	static String redirectToOrgTab(Realm realm, Organization org, String tab) {
		return "redirect:/admin/realms/" + realm.name() + "/organizations/" + org.publicId() + "?tab=" + tab;
	}

	static String normalizeTab(String raw) {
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

	static List<UUID> cleanUuidList(List<UUID> raw) {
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

	static UUID resolveActorUserId(Authentication authentication) {
		if (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return userDetails.getUserId();
		}
		return null;
	}

	static String actorName(Authentication authentication) {
		return authentication != null ? authentication.getName() : null;
	}

	static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
