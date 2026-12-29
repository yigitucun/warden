package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService.CreatedClientSecret;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.client.domain.OAuth2ClientCredentialType;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.web.WardenLocalizer;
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
class AdminClientCredentialController {

	private final OAuth2ClientService clientService;
	private final OAuth2ClientCredentialService credentialService;
	private final AuditLogService auditLogService;
	private final AdminClientViewSupport support;
	private final WardenLocalizer localizer;

	AdminClientCredentialController(
			OAuth2ClientService clientService,
			OAuth2ClientCredentialService credentialService,
			AuditLogService auditLogService,
			AdminClientViewSupport support,
			WardenLocalizer localizer
	) {
		this.clientService = clientService;
		this.credentialService = credentialService;
		this.auditLogService = auditLogService;
		this.support = support;
		this.localizer = localizer;
	}

	@PostMapping("/{id}/credentials/auth-method")
	public String updateAuthMethod(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "authenticationMethod", defaultValue = "") String authenticationMethod,
			@RequestParam(name = "jwkSetUrl", defaultValue = "") String jwkSetUrl,
			@RequestParam(name = "tokenEndpointAuthSigningAlg", defaultValue = "RS256") String signingAlg,
			@RequestParam(name = "x509CertificateSubjectDn", defaultValue = "") String x509SubjectDn,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		String normalizedMethod = authenticationMethod.trim().toLowerCase(Locale.ROOT);
		try {
			OAuth2ClientWithSecret result = this.clientService.updateAuthenticationMethod(
					realm.id(),
					existing.id(),
					List.of(normalizedMethod),
					jwkSetUrl,
					signingAlg,
					x509SubjectDn,
					AdminClientViewSupport.actorName(authentication)
			);
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.CLIENT_UPDATED,
					"CLIENT",
					result.client().id().toString(),
					request,
					result.client().clientId() + " (auth_method=" + normalizedMethod + ")"
			);
			if (result.rawClientSecret() != null) {
				redirectAttributes.addFlashAttribute("generatedClientSecret", result.rawClientSecret());
			}
			redirectAttributes.addFlashAttribute(
					"authMethodStatusMessage", this.localizer.text("admin.clients.status.authMethodUpdated"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + existing.id() + "?tab=credentials";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
			AdminClientForm existingForm = AdminClientForm.fromClient(existing);
			AdminClientForm submittedForm = new AdminClientForm(
					existingForm.clientId(),
					existingForm.clientName(),
					OAuth2ClientService.AUTH_METHOD_NONE.equals(normalizedMethod),
					List.of(normalizedMethod),
					existingForm.grantTypes(),
					existingForm.redirectUrisText(),
					existingForm.postLogoutRedirectUrisText(),
					existingForm.scopesText(),
					existingForm.requirePkce(),
					existingForm.requireConsent(),
					existingForm.includeGroupsClaim(),
					existingForm.accessTokenTtlSeconds(),
					existingForm.refreshTokenTtlSeconds(),
					existingForm.applicationType(),
					existingForm.firstParty(),
					existingForm.description(),
					existingForm.allowedWebOriginsText(),
					existingForm.applicationLoginUri(),
					existingForm.nonVerifiableCallbackOverride(),
					jwkSetUrl,
					signingAlg,
					x509SubjectDn,
					existingForm.iosTeamId(),
					existingForm.iosBundleId(),
					existingForm.androidPackageName(),
					existingForm.androidSha256FingerprintsText(),
					existingForm.loginExperience(),
					existingForm.allowAnyOrgM2m(),
					existingForm.showOrgPrompt()
			);
			this.support.populateDetailDefaults(
					model, layout, realm, existing, submittedForm, AdminClientViewSupport.TAB_CREDENTIALS);
			model.addAttribute("authMethodErrorMessage", this.support.resolveValidationError(ex));
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/credentials/secrets")
	public String createSecret(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "label", defaultValue = "") String label,
			@RequestParam(name = "ttlPreset", defaultValue = "never") String ttlPreset,
			@RequestParam(name = "keepExisting", defaultValue = "false") boolean keepExisting,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		try {
			CreatedClientSecret created = this.credentialService.createSecret(
					realm.id(), existing.id(), label, ttlPreset, keepExisting,
					AdminClientViewSupport.actorName(authentication));
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					keepExisting ? AuditAction.CLIENT_SECRET_CREATED : AuditAction.CLIENT_SECRET_ROTATED,
					"CLIENT",
					existing.id().toString(),
					request,
					existing.clientId() + " (credential=" + created.credential().id() + ", ttl=" + ttlPreset + ")"
			);
			redirectAttributes.addFlashAttribute("generatedClientSecret", created.rawSecret());
			redirectAttributes.addFlashAttribute(
					"secretStatusMessage", this.localizer.text("admin.clients.status.secretRotated"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + existing.id() + "?tab=credentials";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
			this.support.populateDetailDefaults(
					model, layout, realm, existing, AdminClientForm.fromClient(existing), AdminClientViewSupport.TAB_CREDENTIALS);
			model.addAttribute("secretErrorMessage", this.support.resolveValidationError(ex));
			model.addAttribute("openRotateSecretModal", true);
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/credentials/keys")
	public String addKeyOrCertCredential(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestParam(name = "credentialType", defaultValue = "PUBLIC_KEY_JWK") String credentialTypeRaw,
			@RequestParam(name = "label", defaultValue = "") String label,
			@RequestParam(name = "publicJwkJson", defaultValue = "") String publicJwkJson,
			@RequestParam(name = "ttlPreset", defaultValue = "never") String ttlPreset,
			@RequestParam(name = "certPem", defaultValue = "") String certPem,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		String normalizedType = credentialTypeRaw.trim().toUpperCase(Locale.ROOT);
		try {
			OAuth2ClientCredential saved;
			if (OAuth2ClientCredentialType.X509_CERT.name().equals(normalizedType)) {
				saved = this.credentialService.addX509Certificate(
						realm.id(), existing.id(), label, certPem, AdminClientViewSupport.actorName(authentication));
			}
			else {
				saved = this.credentialService.addPublicJwk(
						realm.id(), existing.id(), label, publicJwkJson, ttlPreset,
						AdminClientViewSupport.actorName(authentication));
			}
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					AuditAction.CLIENT_CREDENTIAL_ADDED,
					"CLIENT",
					existing.id().toString(),
					request,
					existing.clientId() + " (type=" + saved.credentialType().name() + ", id=" + saved.id() + ")"
			);
			redirectAttributes.addFlashAttribute(
					"credentialStatusMessage", this.localizer.text("admin.clients.status.credentialAdded"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + existing.id() + "?tab=credentials";
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
			this.support.populateDetailDefaults(
					model, layout, realm, existing, AdminClientForm.fromClient(existing), AdminClientViewSupport.TAB_CREDENTIALS);
			model.addAttribute("credentialErrorMessage", this.support.resolveValidationError(ex));
			model.addAttribute("openAddCredentialModal", true);
			model.addAttribute("credentialFormType", normalizedType);
			return "pages/admin/clients/detail";
		}
	}

	@PostMapping("/{id}/credentials/{credId}/revoke")
	public String revokeCredential(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@PathVariable("credId") UUID credId,
			Authentication authentication,
			HttpServletRequest request,
			RedirectAttributes redirectAttributes
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		try {
			OAuth2ClientCredential revoked = this.credentialService.revokeCredential(realm.id(), existing.id(), credId);
			AuditAction action = revoked.credentialType() == OAuth2ClientCredentialType.CLIENT_SECRET
					? AuditAction.CLIENT_SECRET_REVOKED
					: AuditAction.CLIENT_CREDENTIAL_REVOKED;
			this.auditLogService.recordForActor(
					realm.id(),
					authentication,
					action,
					"CLIENT",
					existing.id().toString(),
					request,
					existing.clientId() + " (type=" + revoked.credentialType().name() + ", id=" + revoked.id() + ")"
			);
			redirectAttributes.addFlashAttribute(
					"credentialStatusMessage", this.localizer.text("admin.clients.status.credentialRevoked"));
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + existing.id() + "?tab=credentials";
		}
		catch (IllegalArgumentException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Credential not found: " + credId, ex);
		}
	}

	@PostMapping("/{id}/secret/rotate")
	public String rotateSecret(
			@PathVariable("realm") String realmName,
			@PathVariable("id") UUID id,
			@RequestHeader(name = AdminClientViewSupport.HX_REQUEST_HEADER, required = false) String hxRequest,
			Authentication authentication,
			CsrfToken csrfToken,
			HttpServletRequest request,
			HttpServletResponse response,
			RedirectAttributes redirectAttributes,
			Model model
	) {
		Realm realm = this.support.getRealmOrNotFound(realmName);
		OAuth2Client existing = this.support.getClientOrNotFound(realm, id);
		try {
			OAuth2ClientWithSecret rotated = this.clientService.rotateSecret(realm.id(), existing.id());
			this.auditLogService.recordForActor(
					realm.id(), authentication, AuditAction.CLIENT_SECRET_ROTATED, "CLIENT",
					rotated.client().id().toString(), request, rotated.client().clientId());
			String statusMessage = this.localizer.text("admin.clients.status.secretRotated");
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", rotated.client());
				model.addAttribute("generatedClientSecret", rotated.rawClientSecret());
				model.addAttribute("secretErrorMessage", null);
				model.addAttribute("secretStatusMessage", statusMessage);
				return "pages/admin/clients/secretSection";
			}
			redirectAttributes.addFlashAttribute("generatedClientSecret", rotated.rawClientSecret());
			redirectAttributes.addFlashAttribute("secretStatusMessage", statusMessage);
			return "redirect:/admin/realms/" + realm.name() + "/clients/" + rotated.client().id() + "?tab=credentials";
		}
		catch (OAuth2ClientNotFoundException ex) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not found: " + id, ex);
		}
		catch (IllegalArgumentException ex) {
			response.setStatus(HttpStatus.UNPROCESSABLE_CONTENT.value());
			String errorMessage = this.localizer.text("admin.clients.error.publicNoSecret");
			AdminLayoutModel layout = this.support.createLayout(realm, authentication, csrfToken);
			if (AdminClientViewSupport.isHtmxRequest(hxRequest)) {
				model.addAttribute("layout", layout);
				model.addAttribute("realm", realm);
				model.addAttribute("client", existing);
				model.addAttribute("generatedClientSecret", null);
				model.addAttribute("secretErrorMessage", errorMessage);
				model.addAttribute("secretStatusMessage", null);
				return "pages/admin/clients/secretSection";
			}
			this.support.populateDetailDefaults(
					model, layout, realm, existing, AdminClientForm.fromClient(existing), AdminClientViewSupport.TAB_CREDENTIALS);
			model.addAttribute("secretErrorMessage", errorMessage);
			return "pages/admin/clients/detail";
		}
	}

}
