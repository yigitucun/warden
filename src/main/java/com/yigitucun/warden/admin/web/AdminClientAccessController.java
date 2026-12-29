package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.ClientConnectionValidationException;
import com.yigitucun.warden.client.application.ClientConnectionsView;
import com.yigitucun.warden.client.application.ClientConnectionsView.ClientIdentityProviderConnectionView;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.resourceserver.application.ClientApiAccessView;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenToastHeaders;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/realms/{realm}/clients")
class AdminClientAccessController {

	private final ResourceServerService resourceServerService;
	private final ClientConnectionService clientConnectionService;
	private final AuditLogService auditLogService;
	private final AdminClientViewSupport support;
	private final WardenLocalizer localizer;

	AdminClientAccessController(
			ResourceServerService resourceServerService,
			ClientConnectionService clientConnectionService,
			AuditLogService auditLogService,
			AdminClientViewSupport support,
			WardenLocalizer localizer
	) {
		this.resourceServerService = resourceServerService;
		this.clientConnectionService = clientConnectionService;
		this.auditLogService = auditLogService;
		this.support = support;
		this.localizer = localizer;
	}

	@PostMapping("/{id}/api-access/{resourceServerId}")
	public String updateApiAccess(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@PathVariable("resourceServerId") UUID resourceServerId,
			@RequestParam(name = "userDelegatedEnabled", defaultValue = "false") boolean userDelegatedEnabled,
			@RequestParam(name = "userDelegatedScopes", required = false) List<String> userDelegatedScopes,
			@RequestParam(name = "clientM2mEnabled", defaultValue = "false") boolean clientM2mEnabled,
			@RequestParam(name = "clientM2mScopes", required = false) List<String> clientM2mScopes,
			@RequestHeader(name = AdminClientViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client client = this.support.getClientOrNotFound(realm, id);
		ResourceServer server = this.resourceServerService.findById(realm.id(), resourceServerId)
				.orElseThrow(() -> new ResponseStatusException(
						HttpStatus.NOT_FOUND, "Resource server not found: " + resourceServerId));
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);

		try {
			this.resourceServerService.updateClientApiAccess(
					realm.id(),
					client.id(),
					server.id(),
					userDelegatedEnabled,
					userDelegatedScopes,
					clientM2mEnabled,
					clientM2mScopes
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.CLIENT_API_ACCESS_UPDATED,
					"CLIENT",
					client.id().toString(),
					request,
					client.clientId() + " -> " + server.identifier()
			);
			String statusMessage = this.localizer.text("admin.clients.apiAccess.status.updated", server.name());
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				List<ClientApiAccessView> apiAccessViews =
						this.resourceServerService.findClientApiAccessViews(realm.id(), client.id());
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", client);
				model.addAttribute("apiAccessViews", apiAccessViews);
				model.addAttribute("apiAccessErrorMessage", null);
				model.addAttribute("openApiAccessModalId", null);
				return "pages/admin/clients/apiAccessTab";
			}
			redirectAttributes.addFlashAttribute("statusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + client.id()
					+ "?tab=" + AdminClientViewSupport.TAB_API_ACCESS;
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveApiAccessValidationError(ex);
			List<ClientApiAccessView> apiAccessViews =
					this.resourceServerService.findClientApiAccessViews(realm.id(), client.id());
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", client);
				model.addAttribute("apiAccessViews", apiAccessViews);
				model.addAttribute("apiAccessErrorMessage", errorMessage);
				model.addAttribute("openApiAccessModalId", server.id().toString());
				return "pages/admin/clients/apiAccessTab";
			}
			this.support.populateDetailDefaults(
					model, layout, realm, client, AdminClientForm.fromClient(client), AdminClientViewSupport.TAB_API_ACCESS);
			model.addAttribute("apiAccessViews", apiAccessViews);
			model.addAttribute("apiAccessErrorMessage", errorMessage);
			model.addAttribute("openApiAccessModalId", server.id().toString());
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/connections")
	public String updateConnections(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "passwordEnabled", defaultValue = "false") boolean passwordEnabled,
			@RequestParam(name = "passkeyEnabled", defaultValue = "false") boolean passkeyEnabled,
			@RequestParam(name = "passkeyEditable", defaultValue = "false") boolean passkeyEditable,
			@RequestParam(name = "enabledIdpIds", required = false) List<UUID> enabledIdpIds,
			@RequestParam(name = "submittedIdpIds", required = false) List<UUID> submittedIdpIds,
			@RequestHeader(name = AdminClientViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client client = this.support.getClientOrNotFound(realm, id);
		AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);

		ClientConnectionsView currentView =
				this.clientConnectionService.getClientConnectionsView(realm.id(), client.id());
		boolean effectivePasskeySetting = passkeyEditable ? passkeyEnabled : currentView.passkeyClientEnabled();

		Set<UUID> enabledSet = enabledIdpIds != null ? new HashSet<>(enabledIdpIds) : Set.of();
		Map<UUID, Boolean> idpOverrides = new LinkedHashMap<>();
		if (submittedIdpIds != null) {
			for (UUID submittedId : submittedIdpIds) {
				idpOverrides.put(submittedId, enabledSet.contains(submittedId));
			}
		}
		else {
			for (ClientIdentityProviderConnectionView idpView : currentView.identityProviders()) {
				if (idpView.realmEnabled()) {
					idpOverrides.put(idpView.provider().id(), enabledSet.contains(idpView.provider().id()));
				}
			}
		}
		for (UUID enabledId : enabledSet) {
			idpOverrides.putIfAbsent(enabledId, Boolean.TRUE);
		}

		try {
			ClientConnectionsView updatedView = this.clientConnectionService.updateConnections(
					realm.id(),
					client.id(),
					passwordEnabled,
					effectivePasskeySetting,
					idpOverrides,
					false
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.CLIENT_CONNECTIONS_UPDATED,
					"CLIENT",
					client.id().toString(),
					request,
					client.clientId()
			);
			String statusMessage = this.localizer.text("admin.clients.connections.status.updated");
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				WardenToastHeaders.addSuccess(response, statusMessage);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", client);
				model.addAttribute("connectionsView", updatedView);
				model.addAttribute("connectionsErrorMessage", null);
				model.addAttribute("connectionsStatusMessage", statusMessage);
				return "pages/admin/clients/connectionsTab";
			}
			redirectAttributes.addFlashAttribute("connectionsStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + client.id()
					+ "?tab=" + AdminClientViewSupport.TAB_CONNECTIONS;
		}
		catch (ClientConnectionValidationException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = resolveConnectionsValidationError(ex);
			ClientConnectionsView submittedView = rebuildSubmittedConnectionsView(
					currentView, realm, passwordEnabled, effectivePasskeySetting, idpOverrides);
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", client);
				model.addAttribute("connectionsView", submittedView);
				model.addAttribute("connectionsErrorMessage", errorMessage);
				model.addAttribute("connectionsStatusMessage", null);
				return "pages/admin/clients/connectionsTab";
			}
			this.support.populateDetailDefaults(
					model, layout, realm, client, AdminClientForm.fromClient(client), AdminClientViewSupport.TAB_CONNECTIONS);
			model.addAttribute("connectionsView", submittedView);
			model.addAttribute("connectionsErrorMessage", errorMessage);
			model.addAttribute("connectionsStatusMessage", null);
			return "pages/admin/clients/detail";
		}
	}

	private String resolveApiAccessValidationError(IllegalArgumentException ex) {
		String lower = ex.getMessage() != null ? ex.getMessage().toLowerCase(Locale.ROOT) : "";
		if (lower.contains("authorization_code")) {
			return this.localizer.text("admin.clients.apiAccess.error.userDelegatedUnsupported");
		}
		if (lower.contains("client_credentials")) {
			return this.localizer.text("admin.clients.apiAccess.error.m2mUnsupported");
		}
		if (lower.contains("not defined on resource server")) {
			return this.localizer.text("admin.clients.apiAccess.error.unknownScope");
		}
		return this.localizer.text("admin.clients.apiAccess.error.validationFailed");
	}

	private ClientConnectionsView rebuildSubmittedConnectionsView(
			ClientConnectionsView current,
			Realm realm,
			boolean passwordEnabled,
			boolean passkeyEnabled,
			Map<UUID, Boolean> idpOverrides
	) {
		List<ClientIdentityProviderConnectionView> idpViews = new ArrayList<>(current.identityProviders().size());
		for (ClientIdentityProviderConnectionView idpView : current.identityProviders()) {
			UUID idpId = idpView.provider().id();
			boolean clientEnabled = idpOverrides.containsKey(idpId)
					? Boolean.TRUE.equals(idpOverrides.get(idpId))
					: idpView.clientEnabled();
			idpViews.add(new ClientIdentityProviderConnectionView(
					idpView.provider(),
					idpView.realmEnabled(),
					clientEnabled,
					idpView.realmEnabled() && clientEnabled
			));
		}
		return new ClientConnectionsView(
				current.client(),
				true,
				passwordEnabled,
				passwordEnabled,
				realm.passkeysEnabled(),
				passkeyEnabled,
				realm.passkeysEnabled() && passkeyEnabled,
				idpViews
		);
	}

	private String resolveConnectionsValidationError(ClientConnectionValidationException ex) {
		return switch (ex.getErrorCode()) {
			case ZERO_EFFECTIVE_CONNECTIONS -> this.localizer.text("admin.clients.connections.error.atLeastOneRequired");
			case UNKNOWN_IDENTITY_PROVIDER -> this.localizer.text("admin.clients.connections.error.invalidIdp");
			case INVALID_INPUT -> this.localizer.text("admin.clients.connections.error.validationFailed");
		};
	}

}
