package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.invitation.application.InvitationPage;
import com.yigitucun.warden.invitation.application.InvitationRequest;
import com.yigitucun.warden.invitation.application.InvitationResendCooldownException;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationConflictException;
import com.yigitucun.warden.invitation.application.UserInvitationNotFoundException;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleNotFoundException;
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
@RequestMapping("/admin/realms/{realm}/invitations")
public class AdminUserInvitationController {

	private static final String HX_REQUEST_HEADER = "HX-Request";

	private final RealmService realmService;
	private final UserInvitationService invitationService;
	private final RoleService roleService;
	private final OAuth2ClientService oauth2ClientService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	public AdminUserInvitationController(
			RealmService realmService,
			UserInvitationService invitationService,
			RoleService roleService,
			OAuth2ClientService oauth2ClientService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.invitationService = invitationService;
		this.roleService = roleService;
		this.oauth2ClientService = oauth2ClientService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	@GetMapping
	public String list(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		AdminLayoutModel layout = this.layoutSupport.createLayout("invitations", realm.name(), authentication, csrfToken);
		InvitationPage invitationPage = this.invitationService.findPageByRealm(realm.id(), page, size);
		boolean emailProviderEnabled = this.invitationService.isEmailProviderEnabled(realm.id());
		boolean templateEnabled = this.invitationService.isInvitationTemplateEnabled(realm.id());

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("invitationPage", invitationPage);
		model.addAttribute("emailProviderEnabled", emailProviderEnabled);
		model.addAttribute("templateEnabled", templateEnabled);
		if (!model.containsAttribute("invitationErrorMessage")) {
			model.addAttribute("invitationErrorMessage", null);
		}
		return "pages/admin/invitations/list";
	}

	@GetMapping("/new")
	public String createForm(
			@PathVariable("realm") String realmName,
			Authentication authentication,
			CsrfToken csrfToken,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		populateCreateModel(model, realm, authentication, csrfToken, "", List.of(new InviteRowInput("", "")), null);
		return "pages/admin/invitations/create";
	}

	@PostMapping
	public String create(
			@PathVariable("realm") String realmName,
			@RequestParam(name = "clientId", defaultValue = "") String clientId,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = getRealmOrNotFound(realmName);
		String trimmedClientId = clientId.trim();
		String[] rawEmails = request.getParameterValues("emails");
		String[] rawRoleIds = request.getParameterValues("roleIds");
		List<InviteRowInput> submittedRows = extractRows(rawEmails, rawRoleIds);

		if (submittedRows.isEmpty()) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateCreateModel(model, realm, authentication, csrfToken, trimmedClientId,
					List.of(new InviteRowInput("", "")),
					this.localizer.text("admin.invitations.error.emailRequired"));
			return "pages/admin/invitations/create";
		}
		if (submittedRows.size() > UserInvitationService.MAX_BATCH_SIZE) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateCreateModel(model, realm, authentication, csrfToken, trimmedClientId,
					submittedRows.subList(0, UserInvitationService.MAX_BATCH_SIZE),
					this.localizer.text("admin.invitations.error.maxBatch", UserInvitationService.MAX_BATCH_SIZE));
			return "pages/admin/invitations/create";
		}

		List<InvitationRequest> requests = new ArrayList<>(submittedRows.size());
		for (InviteRowInput row : submittedRows) {
			List<UUID> roleIds = parseOptionalRoleId(row.roleId());
			if (roleIds == null) {
				response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
				populateCreateModel(model, realm, authentication, csrfToken, trimmedClientId, submittedRows,
						this.localizer.text("admin.invitations.error.invalidRole"));
				return "pages/admin/invitations/create";
			}
			requests.add(new InvitationRequest(row.email(), roleIds));
		}

		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = authentication != null ? authentication.getName() : null;

		try {
			List<IssuedUserInvitation> issued = this.invitationService.createInvitationsBatch(
					realm,
					requests,
					trimmedClientId.isEmpty() ? null : trimmedClientId,
					actorUserId,
					actorName,
					request.getRemoteAddr(),
					request.getHeader("User-Agent")
			);
			String statusMessage = issued.size() == 1
					? this.localizer.text("admin.invitations.status.sentSingle", issued.getFirst().invitation().email())
					: this.localizer.text("admin.invitations.status.sentBatch", issued.size());
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/invitations";
		}
		catch (EmailDeliveryException ex) {
			response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
			populateCreateModel(model, realm, authentication, csrfToken, trimmedClientId, submittedRows,
					resolveEmailDeliveryError(realm.id()));
			return "pages/admin/invitations/create";
		}
		catch (UserInvitationConflictException ex) {
			response.setStatus(HttpStatus.CONFLICT.value());
			populateCreateModel(model, realm, authentication, csrfToken, trimmedClientId, submittedRows, ex.getMessage());
			return "pages/admin/invitations/create";
		}
		catch (RoleNotFoundException | IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			populateCreateModel(model, realm, authentication, csrfToken, trimmedClientId, submittedRows, ex.getMessage());
			return "pages/admin/invitations/create";
		}
	}

	@PostMapping("/{id}/resend")
	public String resend(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID invitationId,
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
			IssuedUserInvitation resent = this.invitationService.resendInvitation(
					realm, invitationId, actorUserId, actorName,
					request.getRemoteAddr(), request.getHeader("User-Agent"));
			String message = this.localizer.text("admin.invitations.status.resent", resent.invitation().email());
			if (isHtmx) {
				WardenToastHeaders.addSuccess(response, message);
				populateRowModel(model, realm, authentication, csrfToken, resent.invitation());
				return "pages/admin/invitations/row";
			}
			redirectAttributes.addFlashAttribute("statusMessage", message);
			return "redirect:/admin/realms/" + realm.name() + "/invitations";
		}
		catch (UserInvitationNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		catch (InvitationResendCooldownException ex) {
			String message = this.localizer.text("admin.invitations.error.resendCooldown", ex.getRetryAfterSeconds());
			if (isHtmx) {
				response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
				WardenToastHeaders.addToast(response, "warning", message, null);
				populateRowModel(model, realm, authentication, csrfToken,
						this.invitationService.getById(realm.id(), invitationId));
				return "pages/admin/invitations/row";
			}
			redirectAttributes.addFlashAttribute("invitationErrorMessage", message);
			return "redirect:/admin/realms/" + realm.name() + "/invitations";
		}
		catch (EmailDeliveryException ex) {
			String message = resolveEmailDeliveryError(realm.id());
			if (isHtmx) {
				response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
				WardenToastHeaders.addToast(response, "error", message, null);
				populateRowModel(model, realm, authentication, csrfToken,
						this.invitationService.getById(realm.id(), invitationId));
				return "pages/admin/invitations/row";
			}
			redirectAttributes.addFlashAttribute("invitationErrorMessage", message);
			return "redirect:/admin/realms/" + realm.name() + "/invitations";
		}
		catch (UserInvitationConflictException ex) {
			if (isHtmx) {
				response.setStatus(HttpStatus.CONFLICT.value());
				WardenToastHeaders.addToast(response, "error", ex.getMessage(), null);
				populateRowModel(model, realm, authentication, csrfToken,
						this.invitationService.getById(realm.id(), invitationId));
				return "pages/admin/invitations/row";
			}
			redirectAttributes.addFlashAttribute("invitationErrorMessage", ex.getMessage());
			return "redirect:/admin/realms/" + realm.name() + "/invitations";
		}
	}

	@PostMapping("/{id}/revoke")
	public String revoke(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID invitationId,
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
			UserInvitationView revoked = this.invitationService.revokeInvitation(
					realm, invitationId, actorUserId, actorName,
					request.getRemoteAddr(), request.getHeader("User-Agent"));
			String message = this.localizer.text("admin.invitations.status.revoked", revoked.email());
			if (isHtmx) {
				WardenToastHeaders.addSuccess(response, message);
				populateRowModel(model, realm, authentication, csrfToken, revoked);
				return "pages/admin/invitations/row";
			}
			redirectAttributes.addFlashAttribute("statusMessage", message);
			return "redirect:/admin/realms/" + realm.name() + "/invitations";
		}
		catch (UserInvitationNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, ex.getMessage());
		}
		catch (UserInvitationConflictException ex) {
			if (isHtmx) {
				response.setStatus(HttpStatus.CONFLICT.value());
				WardenToastHeaders.addToast(response, "error", ex.getMessage(), null);
				populateRowModel(model, realm, authentication, csrfToken,
						this.invitationService.getById(realm.id(), invitationId));
				return "pages/admin/invitations/row";
			}
			redirectAttributes.addFlashAttribute("invitationErrorMessage", ex.getMessage());
			return "redirect:/admin/realms/" + realm.name() + "/invitations";
		}
	}

	private void populateCreateModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			String selectedClientId,
			List<InviteRowInput> rows,
			String errorMessage
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("invitations", realm.name(), authentication, csrfToken);
		List<OAuth2Client> enabledClients = this.oauth2ClientService.findAllByRealm(realm.id()).stream()
				.filter(OAuth2Client::enabled)
				.toList();
		List<Role> roles = this.roleService.findAllByRealm(realm.id());
		boolean emailProviderEnabled = this.invitationService.isEmailProviderEnabled(realm.id());
		boolean templateEnabled = this.invitationService.isInvitationTemplateEnabled(realm.id());

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("clients", enabledClients);
		model.addAttribute("roles", roles);
		model.addAttribute("selectedClientId", selectedClientId);
		model.addAttribute("rows", rows.isEmpty() ? List.of(new InviteRowInput("", "")) : rows);
		model.addAttribute("maxRows", UserInvitationService.MAX_BATCH_SIZE);
		model.addAttribute("emailProviderEnabled", emailProviderEnabled);
		model.addAttribute("templateEnabled", templateEnabled);
		model.addAttribute("errorMessage", errorMessage);
	}

	private void populateRowModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			UserInvitationView invitation
	) {
		AdminLayoutModel layout = this.layoutSupport.createLayout("invitations", realm.name(), authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("invitation", invitation);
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

	private static UUID resolveActorUserId(Authentication authentication) {
		if (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return userDetails.getUserId();
		}
		return null;
	}

	private static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

	private static List<InviteRowInput> extractRows(String[] rawEmails, String[] rawRoleIds) {
		if (rawEmails == null || rawEmails.length == 0) {
			return List.of();
		}
		List<InviteRowInput> result = new ArrayList<>();
		for (int i = 0; i < rawEmails.length; i++) {
			String email = rawEmails[i] != null ? rawEmails[i].trim() : "";
			String roleId = (rawRoleIds != null && i < rawRoleIds.length && rawRoleIds[i] != null)
					? rawRoleIds[i].trim()
					: "";
			if (!email.isEmpty()) {
				result.add(new InviteRowInput(email, roleId));
			}
		}
		return result;
	}

	private static List<UUID> parseOptionalRoleId(String rawRoleId) {
		if (rawRoleId == null || rawRoleId.isBlank()) {
			return List.of();
		}
		try {
			return List.of(UUID.fromString(rawRoleId.trim()));
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	public record InviteRowInput(String email, String roleId) {
	}

}
