package com.yigitucun.warden.admin.web;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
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
@RequestMapping("/admin/realms/{realm}/users")
class AdminUserMembershipController {

	private final RoleService roleService;
	private final GroupService groupService;
	private final AuditLogService auditLogService;
	private final AdminUserViewSupport support;
	private final WardenLocalizer localizer;

	AdminUserMembershipController(
			RoleService roleService,
			GroupService groupService,
			AuditLogService auditLogService,
			AdminUserViewSupport support,
			WardenLocalizer localizer
	) {
		this.roleService = roleService;
		this.groupService = groupService;
		this.auditLogService = auditLogService;
		this.support = support;
		this.localizer = localizer;
	}

	@GetMapping("/{id}/roles")
	public String roles(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
		if (!AdminUserViewSupport.isHtmxRequest(hxRequest)) {
			return "redirect:" + buildUserRolesDetailUrl(realm.name(), existing.id(), query.trim(), page, size);
		}
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", existing);
		this.support.populateRoleAttributes(model, realm, existing, query, page, size);
		model.addAttribute("rolesErrorMessage", null);
		model.addAttribute("rolesStatusMessage", null);
		return "pages/admin/users/rolesSection";
	}

	@GetMapping("/{id}/roles/candidates")
	public String roleCandidates(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		String trimmedQuery = query.trim();
		List<Role> candidates = this.roleService.findRoleCandidatesForUser(
				realm.id(),
				existing.id(),
				trimmedQuery,
				RoleService.DEFAULT_CANDIDATE_LIMIT
		);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", existing);
		model.addAttribute("candidates", candidates);
		model.addAttribute("candidateQuery", trimmedQuery);
		model.addAttribute("roleSearchQuery", roleQuery.trim());
		model.addAttribute("rolePage", Math.max(rolePage, 0));
		model.addAttribute("roleSize", roleSize <= 0 ? RoleService.DEFAULT_PAGE_SIZE : roleSize);
		model.addAttribute("candidateLimit", RoleService.DEFAULT_CANDIDATE_LIMIT);
		return "pages/admin/users/roleCandidates";
	}

	@PostMapping("/{id}/roles")
	public String assignRole(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "roleIds", required = false) List<UUID> roleIds,
			@RequestParam(name = "roleId", required = false) UUID roleId,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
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
		List<UUID> requestedIds = collectRequestedIds(roleIds, roleId, RoleService.MAX_BULK_ASSIGN_SIZE, "role");
		try {
			List<Role> addedRoles = this.roleService.assignRolesToUser(realm.id(), existing.id(), requestedIds);
			for (Role role : addedRoles) {
				this.auditLogService.recordForActor(
						realm.id(), authentication, AuditAction.USER_ROLE_ASSIGNED, "USER",
						existing.id().toString(), request, role.name());
			}
			String statusMessage;
			if (addedRoles.size() == 1) {
				statusMessage = this.localizer.text("admin.users.detail.roles.assigned", addedRoles.getFirst().name());
			}
			else if (addedRoles.size() > 1) {
				statusMessage = this.localizer.text("admin.users.detail.roles.assignedBulk", addedRoles.size());
			}
			else {
				statusMessage = this.localizer.text("admin.users.detail.roles.alreadyAssigned");
			}
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				this.support.populateRoleAttributes(model, realm, existing, roleQuery, rolePage, roleSize);
				model.addAttribute("rolesErrorMessage", null);
				model.addAttribute("rolesStatusMessage", statusMessage);
				return "pages/admin/users/rolesSection";
			}
			redirectAttributes.addFlashAttribute("rolesStatusMessage", statusMessage);
			return "redirect:" + buildUserRolesDetailUrl(realm.name(), existing.id(), roleQuery.trim(), rolePage, roleSize);
		}
		catch (UserNotFoundException | RoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (IllegalArgumentException ex) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage(), ex);
		}
	}

	@DeleteMapping("/{id}/roles/{roleId}")
	public String removeRole(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("roleId") UUID roleId,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveRole(realmName, userId, roleId, roleQuery, rolePage, roleSize,
				hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/roles/{roleId}/delete")
	public String removeRoleViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("roleId") UUID roleId,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveRole(realmName, userId, roleId, roleQuery, rolePage, roleSize,
				hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@GetMapping("/{id}/groups")
	public String groups(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
		if (!AdminUserViewSupport.isHtmxRequest(hxRequest)) {
			return "redirect:" + buildUserGroupsDetailUrl(realm.name(), existing.id(), query.trim(), page, size);
		}
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", existing);
		this.support.populateGroupAttributes(model, realm, existing, query, page, size);
		model.addAttribute("groupsErrorMessage", null);
		model.addAttribute("groupsStatusMessage", null);
		return "pages/admin/users/groupsSection";
	}

	@GetMapping("/{id}/groups/candidates")
	public String groupCandidates(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "groupQ", defaultValue = "") String groupQuery,
			@RequestParam(name = "groupPage", defaultValue = "0") int groupPage,
			@RequestParam(name = "groupSize", defaultValue = "25") int groupSize,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		User existing = this.support.getUserOrNotFound(realm, userId);
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
		String trimmedQuery = query.trim();
		List<Group> candidates = this.groupService.findGroupCandidatesForUser(
				realm.id(),
				existing.id(),
				trimmedQuery,
				GroupService.DEFAULT_CANDIDATE_LIMIT
		);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("user", existing);
		model.addAttribute("candidates", candidates);
		model.addAttribute("candidateQuery", trimmedQuery);
		model.addAttribute("groupSearchQuery", groupQuery.trim());
		model.addAttribute("groupPage", Math.max(groupPage, 0));
		model.addAttribute("groupSize", groupSize <= 0 ? GroupService.DEFAULT_PAGE_SIZE : groupSize);
		model.addAttribute("candidateLimit", GroupService.DEFAULT_CANDIDATE_LIMIT);
		return "pages/admin/users/groupCandidates";
	}

	@PostMapping("/{id}/groups")
	public String addGroup(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@RequestParam(name = "groupIds", required = false) List<UUID> groupIds,
			@RequestParam(name = "groupId", required = false) UUID groupId,
			@RequestParam(name = "groupQ", defaultValue = "") String groupQuery,
			@RequestParam(name = "groupPage", defaultValue = "0") int groupPage,
			@RequestParam(name = "groupSize", defaultValue = "25") int groupSize,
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
		List<UUID> requestedIds = collectRequestedIds(groupIds, groupId, GroupService.MAX_BULK_ASSIGN_SIZE, "group");
		try {
			List<Group> addedGroups = this.groupService.addUserToGroups(realm.id(), existing.id(), requestedIds);
			for (Group group : addedGroups) {
				this.auditLogService.recordForActor(
						realm.id(),
						authentication,
						AuditAction.GROUP_MEMBER_ADDED,
						"GROUP",
						group.id().toString(),
						request,
						group.name() + ": " + existing.username()
				);
			}
			String statusMessage;
			if (addedGroups.size() == 1) {
				statusMessage = this.localizer.text("admin.users.detail.groups.added", addedGroups.getFirst().name());
			}
			else if (addedGroups.size() > 1) {
				statusMessage = this.localizer.text("admin.users.detail.groups.addedBulk", addedGroups.size());
			}
			else {
				statusMessage = this.localizer.text("admin.users.detail.groups.alreadyAssigned");
			}
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				this.support.populateGroupAttributes(model, realm, existing, groupQuery, groupPage, groupSize);
				model.addAttribute("groupsErrorMessage", null);
				model.addAttribute("groupsStatusMessage", statusMessage);
				return "pages/admin/users/groupsSection";
			}
			redirectAttributes.addFlashAttribute("groupsStatusMessage", statusMessage);
			return "redirect:" + buildUserGroupsDetailUrl(realm.name(), existing.id(), groupQuery.trim(), groupPage, groupSize);
		}
		catch (UserNotFoundException | GroupNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (IllegalArgumentException ex) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage(), ex);
		}
	}

	@DeleteMapping("/{id}/groups/{groupId}")
	public String removeGroup(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("groupId") UUID groupId,
			@RequestParam(name = "groupQ", defaultValue = "") String groupQuery,
			@RequestParam(name = "groupPage", defaultValue = "0") int groupPage,
			@RequestParam(name = "groupSize", defaultValue = "25") int groupSize,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveGroup(realmName, userId, groupId, groupQuery, groupPage, groupSize,
				hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/groups/{groupId}/delete")
	public String removeGroupViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID userId,
			@PathVariable("groupId") UUID groupId,
			@RequestParam(name = "groupQ", defaultValue = "") String groupQuery,
			@RequestParam(name = "groupPage", defaultValue = "0") int groupPage,
			@RequestParam(name = "groupSize", defaultValue = "25") int groupSize,
			@RequestHeader(name = AdminUserViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveGroup(realmName, userId, groupId, groupQuery, groupPage, groupSize,
				hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	private String performRemoveGroup(
			String realmName,
			UUID userId,
			UUID groupId,
			String groupQuery,
			int groupPage,
			int groupSize,
			String hxRequest,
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
			Group group = this.groupService.getById(realm.id(), groupId);
			this.groupService.removeMember(realm.id(), group.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.GROUP_MEMBER_REMOVED,
					"GROUP",
					group.id().toString(),
					request,
					group.name() + ": " + existing.username()
			);
			String statusMessage = this.localizer.text("admin.users.detail.groups.removed", group.name());
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				this.support.populateGroupAttributes(model, realm, existing, groupQuery, groupPage, groupSize);
				model.addAttribute("groupsErrorMessage", null);
				model.addAttribute("groupsStatusMessage", statusMessage);
				return "pages/admin/users/groupsSection";
			}
			redirectAttributes.addFlashAttribute("groupsStatusMessage", statusMessage);
			return "redirect:" + buildUserGroupsDetailUrl(realm.name(), existing.id(), groupQuery.trim(), groupPage, groupSize);
		}
		catch (UserNotFoundException | GroupNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
	}

	private String performRemoveRole(
			String realmName,
			UUID userId,
			UUID roleId,
			String roleQuery,
			int rolePage,
			int roleSize,
			String hxRequest,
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
			Role role = this.roleService.getById(realm.id(), roleId);
			this.roleService.removeRoleFromUser(realm.id(), existing.id(), role.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.USER_ROLE_REVOKED, "USER",
					existing.id().toString(), request, role.name());
			String statusMessage = this.localizer.text("admin.users.detail.roles.removed", role.name());
			if (AdminUserViewSupport.isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("user", existing);
				this.support.populateRoleAttributes(model, realm, existing, roleQuery, rolePage, roleSize);
				model.addAttribute("rolesErrorMessage", null);
				model.addAttribute("rolesStatusMessage", statusMessage);
				return "pages/admin/users/rolesSection";
			}
			redirectAttributes.addFlashAttribute("rolesStatusMessage", statusMessage);
			return "redirect:" + buildUserRolesDetailUrl(realm.name(), existing.id(), roleQuery.trim(), rolePage, roleSize);
		}
		catch (UserNotFoundException | RoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
	}

	private static List<UUID> collectRequestedIds(List<UUID> ids, UUID singleId, int maxSize, String itemLabel) {
		LinkedHashSet<UUID> unique = new LinkedHashSet<>();
		if (ids != null) {
			for (UUID id : ids) {
				if (id != null) {
					unique.add(id);
				}
			}
		}
		if (singleId != null) {
			unique.add(singleId);
		}
		if (unique.isEmpty()) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "At least one " + itemLabel + " must be selected");
		}
		if (unique.size() > maxSize) {
			throw new ResponseStatusException(
					HttpStatus.BAD_REQUEST, "Cannot select more than " + maxSize + " " + itemLabel + "s at once");
		}
		return List.copyOf(unique);
	}

	private static String buildUserGroupsDetailUrl(String realmName, UUID userId, String groupQuery, int page, int size) {
		StringBuilder url = new StringBuilder("/admin/realms/")
				.append(realmName)
				.append("/users/")
				.append(userId)
				.append("?tab=groups");
		if (page > 0) {
			url.append("&groupPage=").append(page);
		}
		if (size > 0 && size != GroupService.DEFAULT_PAGE_SIZE) {
			url.append("&groupSize=").append(size);
		}
		if (groupQuery != null && !groupQuery.isEmpty()) {
			url.append("&groupQ=").append(URLEncoder.encode(groupQuery, StandardCharsets.UTF_8));
		}
		return url.toString();
	}

	private static String buildUserRolesDetailUrl(String realmName, UUID userId, String roleQuery, int page, int size) {
		StringBuilder url = new StringBuilder("/admin/realms/")
				.append(realmName)
				.append("/users/")
				.append(userId)
				.append("?tab=roles");
		if (page > 0) {
			url.append("&rolePage=").append(page);
		}
		if (size > 0 && size != RoleService.DEFAULT_PAGE_SIZE) {
			url.append("&roleSize=").append(size);
		}
		if (roleQuery != null && !roleQuery.isEmpty()) {
			url.append("&roleQ=").append(URLEncoder.encode(roleQuery, StandardCharsets.UTF_8));
		}
		return url.toString();
	}

}
