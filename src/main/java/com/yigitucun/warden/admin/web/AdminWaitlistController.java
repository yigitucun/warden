package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.application.SignupBlockedException;
import com.yigitucun.warden.accesscontrol.application.WaitlistConflictException;
import com.yigitucun.warden.accesscontrol.application.WaitlistNotFoundException;
import com.yigitucun.warden.accesscontrol.application.WaitlistPage;
import com.yigitucun.warden.accesscontrol.application.WaitlistService;
import com.yigitucun.warden.accesscontrol.domain.WaitlistEntry;
import com.yigitucun.warden.accesscontrol.domain.WaitlistStatus;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.invitation.application.UserInvitationConflictException;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.domain.WardenUserDetails;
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
@RequestMapping("/admin/realms/{realm}/waitlist")
public class AdminWaitlistController {

	private static final String HX_REQUEST_HEADER = "HX-Request";

	private final RealmService realmService;
	private final WaitlistService waitlistService;
	private final RoleService roleService;
	private final OAuth2ClientService oauth2ClientService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminWaitlistController(
			RealmService realmService,
			WaitlistService waitlistService,
			RoleService roleService,
			OAuth2ClientService oauth2ClientService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.waitlistService = waitlistService;
		this.roleService = roleService;
		this.oauth2ClientService = oauth2ClientService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "status", defaultValue = "") String statusRaw,
			@RequestParam(name = "q", defaultValue = "") String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		WaitlistStatus statusFilter = parseOptionalStatus(statusRaw);
		String trimmedQuery = query.trim();
		WaitlistPage waitlistPage = this.waitlistService.findPageByRealm(
				realm.id(), statusFilter, trimmedQuery, page, size);
		List<Role> roles = this.roleService.findAllByRealm(realm.id());
		List<OAuth2Client> clients = this.oauth2ClientService.findAllByRealm(realm.id()).stream()
				.filter(OAuth2Client::enabled)
				.toList();

		List<AdminBreadcrumbItem> breadcrumbs = List.of(
				new AdminBreadcrumbItem("admin.nav.waitlist", null)
		);
		AdminLayoutModel layout = this.layoutSupport.createLayout("waitlist", realm.name(), authentication, csrfToken, breadcrumbs);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("waitlistPage", waitlistPage);
		model.addAttribute("selectedStatus", statusFilter != null ? statusFilter.name() : "");
		model.addAttribute("searchQuery", trimmedQuery);
		model.addAttribute("roles", roles);
		model.addAttribute("clients", clients);
		model.addAttribute("emailProviderEnabled", this.waitlistService.isEmailProviderEnabled(realm.id()));
		model.addAttribute("templateEnabled", this.waitlistService.isInvitationTemplateEnabled(realm.id()));
		if (!model.containsAttribute("waitlistErrorMessage")) {
			model.addAttribute("waitlistErrorMessage", null);
		}
		return "pages/admin/waitlist/list";
	}

	@PostMapping("/{id}/approve")
	public String approve(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID entryId,
			@RequestParam(name = "roleId", defaultValue = "") String roleIdRaw,
			@RequestParam(name = "clientId", defaultValue = "") String clientId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = authentication != null ? authentication.getName() : null;
		boolean isHtmx = isHtmxRequest(hxRequest);
		List<UUID> roleIds = parseOptionalRoleId(roleIdRaw);
		String normalizedClientId = clientId.trim().isEmpty() ? null : clientId.trim();

		try {
			WaitlistService.ApproveResult result = this.waitlistService.approveAndInvite(
					realm, entryId, roleIds, normalizedClientId, actorUserId, actorName,
					request.getRemoteAddr(), request.getHeader("User-Agent"));
			String message = this.localizer.text("admin.waitlist.status.invited", result.entry().email());
			if (isHtmx) {
				WardenToastHeaders.addSuccess(response, message);
				populateRowModel(model, realm, authentication, csrfToken, result.entry());
				return "pages/admin/waitlist/row";
			}
			redirectAttributes.addFlashAttribute("statusMessage", message);
			return "redirect:/admin/realms/" + realm.name() + "/waitlist";
		}
		catch (WaitlistNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		catch (EmailDeliveryException ex) {
			String message = resolveEmailDeliveryError(realm.id());
			return handleRowError(realm, entryId, message, HttpStatus.SERVICE_UNAVAILABLE, isHtmx,
					authentication, csrfToken, response, redirectAttributes, model);
		}
		catch (SignupBlockedException ex) {
			String message = this.localizer.text("register.error.blockedIdentifier");
			return handleRowError(realm, entryId, message, HttpStatus.FORBIDDEN, isHtmx,
					authentication, csrfToken, response, redirectAttributes, model);
		}
		catch (WaitlistConflictException | UserInvitationConflictException | IllegalArgumentException ex) {
			return handleRowError(realm, entryId, ex.getMessage(), HttpStatus.CONFLICT, isHtmx,
					authentication, csrfToken, response, redirectAttributes, model);
		}
	}

	@PostMapping("/{id}/reject")
	public String reject(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID entryId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = authentication != null ? authentication.getName() : null;
		boolean isHtmx = isHtmxRequest(hxRequest);

		try {
			WaitlistEntry updated = this.waitlistService.reject(
					realm, entryId, actorUserId, actorName,
					request.getRemoteAddr(), request.getHeader("User-Agent"));
			String message = this.localizer.text("admin.waitlist.status.rejected", updated.email());
			if (isHtmx) {
				WardenToastHeaders.addSuccess(response, message);
				populateRowModel(model, realm, authentication, csrfToken, updated);
				return "pages/admin/waitlist/row";
			}
			redirectAttributes.addFlashAttribute("statusMessage", message);
			return "redirect:/admin/realms/" + realm.name() + "/waitlist";
		}
		catch (WaitlistNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		catch (WaitlistConflictException ex) {
			return handleRowError(realm, entryId, ex.getMessage(), HttpStatus.CONFLICT, isHtmx,
					authentication, csrfToken, response, redirectAttributes, model);
		}
	}

	@PostMapping("/{id}/delete")
	public String delete(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID entryId,
			@RequestHeader(name = HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = getRealmOrNotFound(realmName);
		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = authentication != null ? authentication.getName() : null;
		try {
			this.waitlistService.delete(
					realm, entryId, actorUserId, actorName,
					request.getRemoteAddr(), request.getHeader("User-Agent"));
			String message = this.localizer.text("admin.waitlist.status.deleted");
			if (isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, message);
				response.setHeader("HX-Redirect", "/admin/realms/" + realm.name() + "/waitlist");
				return "pages/admin/waitlist/emptyRow";
			}
			redirectAttributes.addFlashAttribute("statusMessage", message);
			return "redirect:/admin/realms/" + realm.name() + "/waitlist";
		}
		catch (WaitlistNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
	}

	private String handleRowError(
			Realm realm,
			UUID entryId,
			String message,
			HttpStatus status,
			boolean isHtmx,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		if (isHtmx) {
			response.setStatus(status.value());
			WardenToastHeaders.addToast(response, "error", message, null);
			populateRowModel(model, realm, authentication, csrfToken,
					this.waitlistService.getById(realm.id(), entryId));
			return "pages/admin/waitlist/row";
		}
		redirectAttributes.addFlashAttribute("waitlistErrorMessage", message);
		return "redirect:/admin/realms/" + realm.name() + "/waitlist";
	}

	private void populateRowModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			WaitlistEntry entry
	) {
		List<AdminBreadcrumbItem> breadcrumbs = List.of(
				new AdminBreadcrumbItem("admin.nav.waitlist", null)
		);
		AdminLayoutModel layout = this.layoutSupport.createLayout("waitlist", realm.name(), authentication, csrfToken, breadcrumbs);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("entry", entry);
	}

	private String resolveEmailDeliveryError(UUID realmId) {
		if (!this.waitlistService.isEmailProviderEnabled(realmId)) {
			return this.localizer.text("admin.invitations.error.emailDisabled");
		}
		if (!this.waitlistService.isInvitationTemplateEnabled(realmId)) {
			return this.localizer.text("admin.invitations.error.templateDisabled");
		}
		return this.localizer.text("admin.invitations.error.emailDeliveryFailed");
	}

	private Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	private static WaitlistStatus parseOptionalStatus(String raw) {
		if (raw == null || raw.isBlank()) {
			return null;
		}
		try {
			return WaitlistStatus.parse(raw);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	private static List<UUID> parseOptionalRoleId(String rawRoleId) {
		if (rawRoleId == null || rawRoleId.isBlank()) {
			return List.of();
		}
		try {
			return List.of(UUID.fromString(rawRoleId.trim()));
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Invalid role ID");
		}
	}

	private static UUID resolveActorUserId(Authentication authentication) {
		if (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return userDetails.getUserId();
		}
		return null;
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

}
