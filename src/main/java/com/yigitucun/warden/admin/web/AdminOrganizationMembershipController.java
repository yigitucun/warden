package com.yigitucun.warden.admin.web;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationGroupView;
import com.yigitucun.warden.organization.application.OrganizationMemberCandidateResult;
import com.yigitucun.warden.organization.application.OrganizationMemberView;
import com.yigitucun.warden.organization.application.OrganizationRoleAlreadyExistsException;
import com.yigitucun.warden.organization.application.OrganizationRoleNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TAB_GROUPS;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TAB_MEMBERS;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TAB_ROLES;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TARGET_ORG;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TARGET_ORG_ROLE;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.cleanUuidList;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.redirectToOrgTab;

@Controller
@RequestMapping("/admin/realms/{realm}/organizations")
public class AdminOrganizationMembershipController {

	private final AdminOrganizationWebSupport support;
	private final OrganizationService organizationService;
	private final WardenLocalizer localizer;

	public AdminOrganizationMembershipController(
			AdminOrganizationWebSupport support,
			OrganizationService organizationService,
			WardenLocalizer localizer
	) {
		this.support = support;
		this.organizationService = organizationService;
		this.localizer = localizer;
	}

	// --- Tab 2: Members ---

	@GetMapping("/{orgId}/members/candidates")
	public String memberCandidates(
			@PathVariable("realm") String realmName,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "q", defaultValue = "") String query,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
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
				this.support.recordAudit(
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationMemberView updated = this.organizationService.setMemberRoles(
					realm.id(), org.id(), userId, cleanUuidList(roleIds));
			this.support.recordAudit(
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		if (this.organizationService.removeMember(realm.id(), org.id(), userId)) {
			this.support.recordAudit(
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationGroupView linked = this.organizationService.linkGroup(
					realm.id(), org.id(), groupId, cleanUuidList(roleIds));
			this.support.recordAudit(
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationGroupView updated = this.organizationService.setGroupRoles(
					realm.id(), org.id(), groupId, cleanUuidList(roleIds));
			this.support.recordAudit(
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		if (this.organizationService.unlinkGroup(realm.id(), org.id(), groupId)) {
			this.support.recordAudit(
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationRole role = this.organizationService.createRole(realm.id(), org.id(), name, description);
			this.support.recordAudit(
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			OrganizationRole role = this.organizationService.updateRole(realm.id(), org.id(), roleId, name, description);
			this.support.recordAudit(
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		try {
			this.organizationService.deleteRole(realm.id(), org.id(), roleId);
			this.support.recordAudit(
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

}
