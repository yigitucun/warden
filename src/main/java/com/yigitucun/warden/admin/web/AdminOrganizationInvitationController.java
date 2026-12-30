package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.admin.web.AdminOrganizationController.OrgConnectionOption;
import com.yigitucun.warden.admin.web.AdminOrganizationController.OrgInviteRowInput;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.invitation.application.InvitationRequest;
import com.yigitucun.warden.invitation.application.InvitationResendCooldownException;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationConflictException;
import com.yigitucun.warden.invitation.application.UserInvitationNotFoundException;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import com.yigitucun.warden.organization.application.OrganizationConnectionsView;
import com.yigitucun.warden.organization.application.OrganizationConnectionsView.OrganizationIdpConnectionView;
import com.yigitucun.warden.organization.application.OrganizationRoleNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.realm.domain.Realm;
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

import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.HX_REQUEST_HEADER;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.TAB_INVITATIONS;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.actorName;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.isHtmxRequest;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.redirectToOrgTab;
import static com.yigitucun.warden.admin.web.AdminOrganizationWebSupport.resolveActorUserId;

@Controller
@RequestMapping("/admin/realms/{realm}/organizations")
public class AdminOrganizationInvitationController {

	private final AdminOrganizationWebSupport support;
	private final OrganizationService organizationService;
	private final UserInvitationService invitationService;
	private final OAuth2ClientService clientService;
	private final WardenLocalizer localizer;

	public AdminOrganizationInvitationController(
			AdminOrganizationWebSupport support,
			OrganizationService organizationService,
			UserInvitationService invitationService,
			OAuth2ClientService clientService,
			WardenLocalizer localizer
	) {
		this.support = support;
		this.organizationService = organizationService;
		this.invitationService = invitationService;
		this.clientService = clientService;
		this.localizer = localizer;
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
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
		String actorName = actorName(authentication);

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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = actorName(authentication);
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
			return handleInvitationActionError(isHtmx, HttpStatus.TOO_MANY_REQUESTS, "warning", message,
					realm, org, invitationId, authentication, csrfToken, response, redirectAttributes, model);
		}
		catch (EmailDeliveryException ex) {
			String message = resolveEmailDeliveryError(realm.id());
			return handleInvitationActionError(isHtmx, HttpStatus.SERVICE_UNAVAILABLE, "error", message,
					realm, org, invitationId, authentication, csrfToken, response, redirectAttributes, model);
		}
		catch (UserInvitationConflictException ex) {
			return handleInvitationActionError(isHtmx, HttpStatus.CONFLICT, "error", ex.getMessage(),
					realm, org, invitationId, authentication, csrfToken, response, redirectAttributes, model);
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
		Realm realm = this.support.getRealmOrNotFound(realmName);
		Organization org = this.support.getOrganizationOrNotFound(realm, orgIdentifier);
		UUID actorUserId = resolveActorUserId(authentication);
		String actorName = actorName(authentication);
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
			return handleInvitationActionError(isHtmx, HttpStatus.CONFLICT, "error", ex.getMessage(),
					realm, org, invitationId, authentication, csrfToken, response, redirectAttributes, model);
		}
	}

	private String handleInvitationActionError(
			boolean isHtmx,
			HttpStatus status,
			String toastLevel,
			String message,
			Realm realm,
			Organization org,
			UUID invitationId,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		if (isHtmx) {
			response.setStatus(status.value());
			WardenToastHeaders.addToast(response, toastLevel, message, null);
			populateInviteRowModel(model, realm, org, authentication, csrfToken,
					this.invitationService.getByOrganizationAndId(realm.id(), org.id(), invitationId));
			return "pages/admin/organizations/invitationRow";
		}
		redirectAttributes.addFlashAttribute("errorMessage", message);
		return redirectToOrgTab(realm, org, TAB_INVITATIONS);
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
		AdminLayoutModel layout = this.support.createOrganizationsLayout(realm, authentication, csrfToken);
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
		AdminLayoutModel layout = this.support.createOrganizationsLayout(realm, authentication, csrfToken);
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

	private String resolveEmailDeliveryError(UUID realmId) {
		if (!this.invitationService.isEmailProviderEnabled(realmId)) {
			return this.localizer.text("admin.invitations.error.emailDisabled");
		}
		if (!this.invitationService.isInvitationTemplateEnabled(realmId)) {
			return this.localizer.text("admin.invitations.error.templateDisabled");
		}
		return this.localizer.text("admin.invitations.error.emailDeliveryFailed");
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

}
