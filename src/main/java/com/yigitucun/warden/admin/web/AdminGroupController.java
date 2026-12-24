package com.yigitucun.warden.admin.web;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.group.application.GroupAlreadyExistsException;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.application.GroupSummaryPage;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.RolePage;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserPage;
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
@RequestMapping("/admin/realms/{realm}/groups")
public class AdminGroupController {

	private static final String HX_REQUEST_HEADER = "HX-Request";
	private static final String HX_REDIRECT_HEADER = "HX-Redirect";

	private final RealmService realmService;
	private final GroupService groupService;
	private final UserService userService;
	private final RoleService roleService;
	private final AuditLogService auditLogService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminGroupController(
			RealmService realmService,
			GroupService groupService,
			UserService userService,
			RoleService roleService,
			AuditLogService auditLogService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.groupService = groupService;
		this.userService = userService;
		this.roleService = roleService;
		this.auditLogService = auditLogService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
		String trimmedQuery = query.trim();
		GroupSummaryPage groupPage = this.groupService.findSummariesPage(realm.id(), trimmedQuery, page, size);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("groupPage", groupPage);
		model.addAttribute("searchQuery", trimmedQuery);
		if (!model.containsAttribute("statusMessage")) {
			model.addAttribute("statusMessage", null);
		}
		if (!model.containsAttribute("errorMessage")) {
			model.addAttribute("errorMessage", null);
		}
		return "pages/admin/groups/list";
	}

	@GetMapping("/new")
	public String createForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		populateCreateModel(model, realm, authentication, csrfToken, "", "", null);
		return "pages/admin/groups/create";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "description", defaultValue = "") String description,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String trimmedName = name.trim();
		String trimmedDescription = description.trim();

		try {
			Group created = this.groupService.create(realm.id(), trimmedName, trimmedDescription);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.GROUP_CREATED, "GROUP", created.id().toString(), request, created.name());
			String redirectTarget = "/admin/realms/" + realm.name() + "/groups/" + created.id();
			if (isHtmxRequest(hxRequest)) {
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				populateCreateModel(model, realm, authentication, csrfToken, "", "", null);
				return "pages/admin/groups/createForm";
			}
			redirectAttributes.addFlashAttribute(
					"editStatusMessage",
					this.localizer.text("admin.groups.status.created", created.name())
			);
			return "redirect:" + redirectTarget;
		}
		catch (GroupAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.groups.error.alreadyExists", trimmedName);
			populateCreateModel(model, realm, authentication, csrfToken, trimmedName, trimmedDescription, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/groups/createForm" : "pages/admin/groups/create";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(trimmedName, ex);
			populateCreateModel(model, realm, authentication, csrfToken, trimmedName, trimmedDescription, errorMessage);
			return isHtmxRequest(hxRequest) ? "pages/admin/groups/createForm" : "pages/admin/groups/create";
		}
	}

	@GetMapping("/{id}")
	public String detail(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@RequestParam(name = "memberQ", defaultValue = "") String memberQuery,
			@RequestParam(name = "memberPage", defaultValue = "0") int memberPage,
			@RequestParam(name = "memberSize", defaultValue = "25") int memberSize,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Group group = getGroupOrNotFound(realm, groupId);
		AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("group", group);
		model.addAttribute("name", group.name());
		model.addAttribute("description", emptyIfNull(group.description()));
		populateMemberAttributes(model, realm, group, memberQuery, memberPage, memberSize);
		populateRoleAttributes(model, realm, group, roleQuery, rolePage, roleSize);
		if (!model.containsAttribute("editErrorMessage")) {
			model.addAttribute("editErrorMessage", null);
		}
		if (!model.containsAttribute("editStatusMessage")) {
			model.addAttribute("editStatusMessage", null);
		}
		if (!model.containsAttribute("membersErrorMessage")) {
			model.addAttribute("membersErrorMessage", null);
		}
		if (!model.containsAttribute("membersStatusMessage")) {
			model.addAttribute("membersStatusMessage", null);
		}
		if (!model.containsAttribute("rolesErrorMessage")) {
			model.addAttribute("rolesErrorMessage", null);
		}
		if (!model.containsAttribute("rolesStatusMessage")) {
			model.addAttribute("rolesStatusMessage", null);
		}
		if (!model.containsAttribute("deleteErrorMessage")) {
			model.addAttribute("deleteErrorMessage", null);
		}
		return "pages/admin/groups/detail";
	}

	@GetMapping("/{id}/members")
	public String members(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Group group = getGroupOrNotFound(realm, groupId);
		if (!isHtmxRequest(hxRequest)) {
			return "redirect:" + buildGroupDetailUrl(realm.name(), group.id(), query.trim(), page, size);
		}
		AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("group", group);
		populateMemberAttributes(model, realm, group, query, page, size);
		model.addAttribute("membersErrorMessage", null);
		model.addAttribute("membersStatusMessage", null);
		return "pages/admin/groups/membersSection";
	}

	@GetMapping("/{id}/members/candidates")
	public String memberCandidates(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "memberQ", defaultValue = "") String memberQuery,
			@RequestParam(name = "memberPage", defaultValue = "0") int memberPage,
			@RequestParam(name = "memberSize", defaultValue = "25") int memberSize,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Group group = getGroupOrNotFound(realm, groupId);
		AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
		String trimmedQuery = query.trim();
		List<User> candidates = this.groupService.findMemberCandidates(
				realm.id(),
				group.id(),
				trimmedQuery,
				GroupService.DEFAULT_CANDIDATE_LIMIT
		);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("group", group);
		model.addAttribute("candidates", candidates);
		model.addAttribute("candidateQuery", trimmedQuery);
		model.addAttribute("memberSearchQuery", memberQuery.trim());
		model.addAttribute("memberPage", Math.max(memberPage, 0));
		model.addAttribute("memberSize", memberSize <= 0 ? GroupService.DEFAULT_PAGE_SIZE : memberSize);
		model.addAttribute("candidateLimit", GroupService.DEFAULT_CANDIDATE_LIMIT);
		return "pages/admin/groups/memberCandidates";
	}

	@PostMapping("/{id}")
	public String update(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@RequestParam(name = "name", defaultValue = "") String name,
			@RequestParam(name = "description", defaultValue = "") String description,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Group existing = getGroupOrNotFound(realm, groupId);
		String trimmedName = name.trim();
		String trimmedDescription = description.trim();

		try {
			Group updated = this.groupService.update(realm.id(), existing.id(), trimmedName, trimmedDescription);
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.GROUP_UPDATED, "GROUP", updated.id().toString(), request, updated.name());
			String statusMessage = this.localizer.text("admin.groups.status.updated");
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("group", updated);
				model.addAttribute("name", updated.name());
				model.addAttribute("description", emptyIfNull(updated.description()));
				model.addAttribute("editErrorMessage", null);
				model.addAttribute("editStatusMessage", statusMessage);
				return "pages/admin/groups/editForm";
			}
			redirectAttributes.addFlashAttribute("editStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/groups/" + updated.id();
		}
		catch (GroupNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Group not found: " + groupId, ex);
		}
		catch (GroupAlreadyExistsException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			String errorMessage = this.localizer.text("admin.groups.error.alreadyExists", trimmedName);
			return renderEditError(realm, existing, trimmedName, trimmedDescription, errorMessage, hxRequest, authentication, csrfToken, model);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveValidationError(trimmedName, ex);
			return renderEditError(realm, existing, trimmedName, trimmedDescription, errorMessage, hxRequest, authentication, csrfToken, model);
		}
	}

	@DeleteMapping("/{id}")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@RequestParam(name = "view", defaultValue = "detail") String view,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performDelete(realmName, groupId, view, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/delete")
	public String deleteViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@RequestParam(name = "view", defaultValue = "detail") String view,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performDelete(realmName, groupId, view, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/members")
	public String addMember(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@RequestParam(name = "userIds", required = false) List<UUID> userIds,
			@RequestParam(name = "userId", required = false) UUID userId,
			@RequestParam(name = "memberQ", defaultValue = "") String memberQuery,
			@RequestParam(name = "memberPage", defaultValue = "0") int memberPage,
			@RequestParam(name = "memberSize", defaultValue = "25") int memberSize,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Group group = getGroupOrNotFound(realm, groupId);
		List<UUID> requestedIds = collectRequestedIds(userIds, userId, GroupService.MAX_BULK_ASSIGN_SIZE, "user");
		try {
			List<User> addedUsers = this.groupService.addMembers(realm.id(), group.id(), requestedIds);
			for (User user : addedUsers) {
				this.auditLogService.recordForActor(
						realm.id(),
						authentication,
						AuditAction.GROUP_MEMBER_ADDED,
						"GROUP",
						group.id().toString(),
						request,
						group.name() + ": " + user.username()
				);
			}
			String statusMessage;
			if (addedUsers.size() == 1) {
				statusMessage = this.localizer.text("admin.groups.detail.members.added", addedUsers.getFirst().username());
			}
			else if (addedUsers.size() > 1) {
				statusMessage = this.localizer.text("admin.groups.detail.members.addedBulk", addedUsers.size());
			}
			else {
				statusMessage = this.localizer.text("admin.groups.detail.members.alreadyMembers");
			}
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("group", group);
				populateMemberAttributes(model, realm, group, memberQuery, memberPage, memberSize);
				model.addAttribute("membersErrorMessage", null);
				model.addAttribute("membersStatusMessage", statusMessage);
				return "pages/admin/groups/membersSection";
			}
			redirectAttributes.addFlashAttribute("membersStatusMessage", statusMessage);
			return "redirect:" + buildGroupDetailUrl(realm.name(), group.id(), memberQuery.trim(), memberPage, memberSize);
		}
		catch (GroupNotFoundException | UserNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (IllegalArgumentException ex) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage(), ex);
		}
	}

	@DeleteMapping("/{id}/members/{userId}")
	public String removeMember(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@PathVariable("userId") UUID userId,
			@RequestParam(name = "memberQ", defaultValue = "") String memberQuery,
			@RequestParam(name = "memberPage", defaultValue = "0") int memberPage,
			@RequestParam(name = "memberSize", defaultValue = "25") int memberSize,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveMember(realmName, groupId, userId, memberQuery, memberPage, memberSize, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/members/{userId}/delete")
	public String removeMemberViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@PathVariable("userId") UUID userId,
			@RequestParam(name = "memberQ", defaultValue = "") String memberQuery,
			@RequestParam(name = "memberPage", defaultValue = "0") int memberPage,
			@RequestParam(name = "memberSize", defaultValue = "25") int memberSize,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveMember(realmName, groupId, userId, memberQuery, memberPage, memberSize, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@GetMapping("/{id}/roles")
	public String roles(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Group group = getGroupOrNotFound(realm, groupId);
		if (!isHtmxRequest(hxRequest)) {
			return "redirect:" + buildGroupRolesDetailUrl(realm.name(), group.id(), query.trim(), page, size);
		}
		AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("group", group);
		populateRoleAttributes(model, realm, group, query, page, size);
		model.addAttribute("rolesErrorMessage", null);
		model.addAttribute("rolesStatusMessage", null);
		return "pages/admin/groups/rolesSection";
	}

	@GetMapping("/{id}/roles/candidates")
	public String roleCandidates(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Group group = getGroupOrNotFound(realm, groupId);
		AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
		String trimmedQuery = query.trim();
		List<Role> candidates = this.groupService.findRoleCandidates(
				realm.id(),
				group.id(),
				trimmedQuery,
				GroupService.DEFAULT_CANDIDATE_LIMIT
		);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("group", group);
		model.addAttribute("candidates", candidates);
		model.addAttribute("candidateQuery", trimmedQuery);
		model.addAttribute("roleSearchQuery", roleQuery.trim());
		model.addAttribute("rolePage", Math.max(rolePage, 0));
		model.addAttribute("roleSize", roleSize <= 0 ? GroupService.DEFAULT_PAGE_SIZE : roleSize);
		model.addAttribute("candidateLimit", GroupService.DEFAULT_CANDIDATE_LIMIT);
		return "pages/admin/groups/roleCandidates";
	}

	@PostMapping("/{id}/roles")
	public String addRole(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@RequestParam(name = "roleIds", required = false) List<UUID> roleIds,
			@RequestParam(name = "roleId", required = false) UUID roleId,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Group group = getGroupOrNotFound(realm, groupId);
		List<UUID> requestedIds = collectRequestedIds(roleIds, roleId, GroupService.MAX_BULK_ASSIGN_SIZE, "role");
		try {
			List<Role> addedRoles = this.groupService.addRoles(realm.id(), group.id(), requestedIds);
			for (Role role : addedRoles) {
				this.auditLogService.recordForActor(
						realm.id(),
						authentication,
						AuditAction.GROUP_ROLE_ASSIGNED,
						"GROUP",
						group.id().toString(),
						request,
						group.name() + ": " + role.name()
				);
			}
			String statusMessage;
			if (addedRoles.size() == 1) {
				statusMessage = this.localizer.text("admin.groups.detail.roles.assigned", addedRoles.getFirst().name());
			}
			else if (addedRoles.size() > 1) {
				statusMessage = this.localizer.text("admin.groups.detail.roles.assignedBulk", addedRoles.size());
			}
			else {
				statusMessage = this.localizer.text("admin.groups.detail.roles.alreadyAssigned");
			}
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("group", group);
				populateRoleAttributes(model, realm, group, roleQuery, rolePage, roleSize);
				model.addAttribute("rolesErrorMessage", null);
				model.addAttribute("rolesStatusMessage", statusMessage);
				return "pages/admin/groups/rolesSection";
			}
			redirectAttributes.addFlashAttribute("rolesStatusMessage", statusMessage);
			return "redirect:" + buildGroupRolesDetailUrl(realm.name(), group.id(), roleQuery.trim(), rolePage, roleSize);
		}
		catch (GroupNotFoundException | RoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
		catch (IllegalArgumentException ex) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, ex.getMessage(), ex);
		}
	}

	@DeleteMapping("/{id}/roles/{roleId}")
	public String removeRole(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@PathVariable("roleId") UUID roleId,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveRole(realmName, groupId, roleId, roleQuery, rolePage, roleSize, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	@PostMapping("/{id}/roles/{roleId}/delete")
	public String removeRoleViaPost(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID groupId,
			@PathVariable("roleId") UUID roleId,
			@RequestParam(name = "roleQ", defaultValue = "") String roleQuery,
			@RequestParam(name = "rolePage", defaultValue = "0") int rolePage,
			@RequestParam(name = "roleSize", defaultValue = "25") int roleSize,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		return performRemoveRole(realmName, groupId, roleId, roleQuery, rolePage, roleSize, hxRequest, authentication, csrfToken, request, response, redirectAttributes, model);
	}

	private String performDelete(
			String realmName,
			UUID groupId,
			String view,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Group existing = getGroupOrNotFound(realm, groupId);
		try {
			this.groupService.delete(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.GROUP_DELETED, "GROUP", existing.id().toString(), request, existing.name());
			String statusMessage = this.localizer.text("admin.groups.status.deleted", existing.name());
			String redirectTarget = "/admin/realms/" + realm.name() + "/groups";
			if (isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				if ("list".equals(view)) {
					WardenToastHeaders.addSuccess(response, statusMessage);
					model.addAttribute(
							"groupPage",
							this.groupService.findSummariesPage(realm.id(), null, 0, GroupService.DEFAULT_PAGE_SIZE)
					);
					model.addAttribute("searchQuery", "");
					model.addAttribute("statusMessage", statusMessage);
					model.addAttribute("errorMessage", null);
					return "pages/admin/groups/groupsSection";
				}
				response.setHeader(HX_REDIRECT_HEADER, redirectTarget);
				model.addAttribute("group", existing);
				model.addAttribute("deleteErrorMessage", null);
				return "pages/admin/groups/dangerSection";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:" + redirectTarget;
		}
		catch (GroupNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Group not found: " + groupId, ex);
		}
	}

	private String performRemoveMember(
			String realmName,
			UUID groupId,
			UUID userId,
			String memberQuery,
			int memberPage,
			int memberSize,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		Group group = getGroupOrNotFound(realm, groupId);
		try {
			User user = this.userService.getById(realm.id(), userId);
			this.groupService.removeMember(realm.id(), group.id(), user.id());
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.GROUP_MEMBER_REMOVED,
					"GROUP",
					group.id().toString(),
					request,
					group.name() + ": " + user.username()
			);
			String statusMessage = this.localizer.text("admin.groups.detail.members.removed", user.username());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("group", group);
				populateMemberAttributes(model, realm, group, memberQuery, memberPage, memberSize);
				model.addAttribute("membersErrorMessage", null);
				model.addAttribute("membersStatusMessage", statusMessage);
				return "pages/admin/groups/membersSection";
			}
			redirectAttributes.addFlashAttribute("membersStatusMessage", statusMessage);
			return "redirect:" + buildGroupDetailUrl(realm.name(), group.id(), memberQuery.trim(), memberPage, memberSize);
		}
		catch (GroupNotFoundException | UserNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
	}

	private String performRemoveRole(
			String realmName,
			UUID groupId,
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
		Realm realm = getRealmOrNotFound(realmName);
		Group group = getGroupOrNotFound(realm, groupId);
		try {
			Role role = this.roleService.getById(realm.id(), roleId);
			this.groupService.removeRole(realm.id(), group.id(), role.id());
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.GROUP_ROLE_REVOKED,
					"GROUP",
					group.id().toString(),
					request,
					group.name() + ": " + role.name()
			);
			String statusMessage = this.localizer.text("admin.groups.detail.roles.removed", role.name());
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("group", group);
				populateRoleAttributes(model, realm, group, roleQuery, rolePage, roleSize);
				model.addAttribute("rolesErrorMessage", null);
				model.addAttribute("rolesStatusMessage", statusMessage);
				return "pages/admin/groups/rolesSection";
			}
			redirectAttributes.addFlashAttribute("rolesStatusMessage", statusMessage);
			return "redirect:" + buildGroupRolesDetailUrl(realm.name(), group.id(), roleQuery.trim(), rolePage, roleSize);
		}
		catch (GroupNotFoundException | RoleNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage(), ex);
		}
	}

	private String renderEditError(
			Realm realm,
			Group group,
			String name,
			String description,
			String errorMessage,
			String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("group", group);
		model.addAttribute("name", name);
		model.addAttribute("description", description);
		model.addAttribute("editErrorMessage", errorMessage);
		model.addAttribute("editStatusMessage", null);
		if (isHtmxRequest(hxRequest)) {
			return "pages/admin/groups/editForm";
		}
		populateMemberAttributes(model, realm, group, "", 0, GroupService.DEFAULT_PAGE_SIZE);
		populateRoleAttributes(model, realm, group, "", 0, GroupService.DEFAULT_PAGE_SIZE);
		model.addAttribute("membersErrorMessage", null);
		model.addAttribute("membersStatusMessage", null);
		model.addAttribute("rolesErrorMessage", null);
		model.addAttribute("rolesStatusMessage", null);
		model.addAttribute("deleteErrorMessage", null);
		return "pages/admin/groups/detail";
	}

	private void populateCreateModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			String name,
			String description,
			String errorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("groups", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("name", name);
		model.addAttribute("description", description);
		model.addAttribute("errorMessage", errorMessage);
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
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Cannot select more than " + maxSize + " " + itemLabel + "s at once");
		}
		return List.copyOf(unique);
	}

	private void populateMemberAttributes(
			Model model,
			Realm realm,
			Group group,
			String memberQuery,
			int page,
			int size
	) {
		String trimmedQuery = memberQuery != null ? memberQuery.trim() : "";
		UserPage memberPage = this.groupService.findMembersPage(realm.id(), group.id(), trimmedQuery, page, size);
		model.addAttribute("memberPage", memberPage);
		model.addAttribute("memberSearchQuery", trimmedQuery);
	}

	private void populateRoleAttributes(
			Model model,
			Realm realm,
			Group group,
			String roleQuery,
			int page,
			int size
	) {
		String trimmedQuery = roleQuery != null ? roleQuery.trim() : "";
		RolePage rolePage = this.groupService.findRolesPage(realm.id(), group.id(), trimmedQuery, page, size);
		model.addAttribute("rolePage", rolePage);
		model.addAttribute("roleSearchQuery", trimmedQuery);
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private Group getGroupOrNotFound(Realm realm, UUID groupId) {
		return this.groupService.findById(realm.id(), groupId)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Group not found: " + groupId));
	}

	private String resolveValidationError(String trimmedName, IllegalArgumentException ex) {
		if (trimmedName.isEmpty()) {
			return this.localizer.text("admin.groups.error.nameRequired");
		}
		String message = ex.getMessage() != null ? ex.getMessage().toLowerCase(Locale.ROOT) : "";
		if (message.contains("description")) {
			return this.localizer.text("admin.groups.error.descriptionTooLong");
		}
		return this.localizer.text("admin.groups.error.nameInvalid");
	}

	private static String buildGroupDetailUrl(String realmName, UUID groupId, String memberQuery, int page, int size) {
		StringBuilder url = new StringBuilder("/admin/realms/")
				.append(realmName)
				.append("/groups/")
				.append(groupId);
		boolean hasParam = false;
		if (page > 0) {
			url.append("?memberPage=").append(page);
			hasParam = true;
		}
		if (size > 0 && size != GroupService.DEFAULT_PAGE_SIZE) {
			url.append(hasParam ? "&" : "?").append("memberSize=").append(size);
			hasParam = true;
		}
		if (memberQuery != null && !memberQuery.isEmpty()) {
			url.append(hasParam ? "&" : "?")
					.append("memberQ=")
					.append(URLEncoder.encode(memberQuery, StandardCharsets.UTF_8));
		}
		return url.toString();
	}

	private static String buildGroupRolesDetailUrl(String realmName, UUID groupId, String roleQuery, int page, int size) {
		StringBuilder url = new StringBuilder("/admin/realms/")
				.append(realmName)
				.append("/groups/")
				.append(groupId);
		boolean hasParam = false;
		if (page > 0) {
			url.append("?rolePage=").append(page);
			hasParam = true;
		}
		if (size > 0 && size != GroupService.DEFAULT_PAGE_SIZE) {
			url.append(hasParam ? "&" : "?").append("roleSize=").append(size);
			hasParam = true;
		}
		if (roleQuery != null && !roleQuery.isEmpty()) {
			url.append(hasParam ? "&" : "?")
					.append("roleQ=")
					.append(URLEncoder.encode(roleQuery, StandardCharsets.UTF_8));
		}
		return url.toString();
	}

	private static String emptyIfNull(String value) {
		return value != null ? value : "";
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
