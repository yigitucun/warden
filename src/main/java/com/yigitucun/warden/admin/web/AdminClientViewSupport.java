package com.yigitucun.warden.admin.web;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.client.application.OAuth2ClientPage;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.client.domain.OAuth2ClientCredentialType;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.web.WardenLocalizer;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Component;
import org.springframework.ui.Model;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.FlashMap;
import org.springframework.web.servlet.FlashMapManager;
import org.springframework.web.servlet.support.RequestContextUtils;

@Component
class AdminClientViewSupport {

	static final String HX_REQUEST_HEADER = "HX-Request";
	static final String HX_REDIRECT_HEADER = "HX-Redirect";
	static final String TAB_SETTINGS = "settings";
	static final String TAB_URLS = "urls";
	static final String TAB_CREDENTIALS = "credentials";
	static final String TAB_API_ACCESS = "api-access";
	static final String TAB_CONNECTIONS = "connections";
	static final String TAB_CLAIM_TEMPLATES = "claim-templates";

	private final RealmService realmService;
	private final OAuth2ClientService clientService;
	private final OAuth2ClientCredentialService credentialService;
	private final ResourceServerService resourceServerService;
	private final ClientConnectionService clientConnectionService;
	private final AdminLayoutSupport layoutSupport;
	private final WardenLocalizer localizer;

	AdminClientViewSupport(
			RealmService realmService,
			OAuth2ClientService clientService,
			OAuth2ClientCredentialService credentialService,
			ResourceServerService resourceServerService,
			ClientConnectionService clientConnectionService,
			AdminLayoutSupport layoutSupport,
			WardenLocalizer localizer
	) {
		this.realmService = realmService;
		this.clientService = clientService;
		this.credentialService = credentialService;
		this.resourceServerService = resourceServerService;
		this.clientConnectionService = clientConnectionService;
		this.layoutSupport = layoutSupport;
		this.localizer = localizer;
	}

	Realm getRealmOrNotFound(String realmName) {
		return this.realmService.findByName(realmName)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Realm not found: " + realmName));
	}

	OAuth2Client getClientOrNotFound(Realm realm, UUID id) {
		return this.clientService.findById(realm.id(), id)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not found: " + id));
	}

	AdminLayoutModel createLayout(Realm realm, Authentication authentication, CsrfToken csrfToken) {
		return this.layoutSupport.createLayout("clients", realm.name(), authentication, csrfToken);
	}

	void populateListModel(
			Model model,
			Realm realm,
			String query,
			int page,
			int size,
			Authentication authentication,
			CsrfToken csrfToken,
			AdminClientForm createForm,
			String createErrorMessage,
			boolean openCreateModal
	) {
		AdminLayoutModel layout = createLayout(realm, authentication, csrfToken);
		String trimmedQuery = query != null ? query.trim() : "";
		OAuth2ClientPage clientPage = this.clientService.findPageByRealm(realm.id(), trimmedQuery, page, size);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("clientPage", clientPage);
		model.addAttribute("searchQuery", trimmedQuery);
		model.addAttribute("createForm", createForm);
		model.addAttribute("createErrorMessage", createErrorMessage);
		model.addAttribute("openCreateModal", openCreateModal);
	}

	void populateCreateModalModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			AdminClientForm form,
			String errorMessage
	) {
		AdminLayoutModel layout = createLayout(realm, authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("form", form);
		model.addAttribute("createErrorMessage", errorMessage);
	}

	void populateCreateModel(
			Model model,
			Realm realm,
			Authentication authentication,
			CsrfToken csrfToken,
			AdminClientForm form,
			String errorMessage
	) {
		AdminLayoutModel layout = createLayout(realm, authentication, csrfToken);
		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("form", form);
		model.addAttribute("errorMessage", errorMessage);
	}

	void populateDetailDefaults(
			Model model,
			AdminLayoutModel layout,
			Realm realm,
			OAuth2Client client,
			AdminClientForm form,
			String activeTab
	) {
		List<OAuth2ClientCredential> allCredentials = this.credentialService.findAllForClient(realm.id(), client.id());
		List<OAuth2ClientCredential> secretCredentials = allCredentials.stream()
				.filter(c -> c.credentialType() == OAuth2ClientCredentialType.CLIENT_SECRET)
				.toList();
		List<OAuth2ClientCredential> keyCertCredentials = allCredentials.stream()
				.filter(c -> c.credentialType() == OAuth2ClientCredentialType.PUBLIC_KEY_JWK
						|| c.credentialType() == OAuth2ClientCredentialType.X509_CERT)
				.toList();
		long activeKeyCertCount = this.credentialService.countActiveKeyOrCertCredentials(realm.id(), client.id());

		model.addAttribute("layout", layout);
		model.addAttribute("realm", realm);
		model.addAttribute("client", client);
		model.addAttribute("form", form);
		model.addAttribute("activeTab", activeTab);
		model.addAttribute("secretCredentials", secretCredentials);
		model.addAttribute("keyCertCredentials", keyCertCredentials);
		model.addAttribute("activeKeyCertCount", activeKeyCertCount);
		model.addAttribute("maxKeyCertCredentials", OAuth2ClientCredentialService.MAX_ACTIVE_KEY_OR_CERT_CREDENTIALS);
		if (!model.containsAttribute("apiAccessViews")) {
			model.addAttribute("apiAccessViews",
					TAB_API_ACCESS.equals(activeTab)
							? this.resourceServerService.findClientApiAccessViews(realm.id(), client.id())
							: List.of());
		}
		if (!model.containsAttribute("apiAccessErrorMessage")) {
			model.addAttribute("apiAccessErrorMessage", null);
		}
		if (!model.containsAttribute("openApiAccessModalId")) {
			model.addAttribute("openApiAccessModalId", null);
		}
		if (!model.containsAttribute("connectionsView")) {
			model.addAttribute("connectionsView",
					TAB_CONNECTIONS.equals(activeTab)
							? this.clientConnectionService.getClientConnectionsView(realm.id(), client.id())
							: null);
		}
		if (!model.containsAttribute("connectionsErrorMessage")) {
			model.addAttribute("connectionsErrorMessage", null);
		}
		if (!model.containsAttribute("connectionsStatusMessage")) {
			model.addAttribute("connectionsStatusMessage", null);
		}
		if (!model.containsAttribute("claimTemplates")) {
			model.addAttribute("claimTemplates", client.claimTemplates());
		}
		if (!model.containsAttribute("claimTemplateErrorMessage")) {
			model.addAttribute("claimTemplateErrorMessage", null);
		}
		if (!model.containsAttribute("claimTemplateStatusMessage")) {
			model.addAttribute("claimTemplateStatusMessage", null);
		}
		if (!model.containsAttribute("claimTemplateFormName")) {
			model.addAttribute("claimTemplateFormName", "");
		}
		if (!model.containsAttribute("claimTemplateFormSource")) {
			model.addAttribute("claimTemplateFormSource", "USER_PUBLIC_METADATA");
		}
		if (!model.containsAttribute("claimTemplateFormPath")) {
			model.addAttribute("claimTemplateFormPath", "");
		}
		if (!model.containsAttribute("claimTemplateFormStaticValue")) {
			model.addAttribute("claimTemplateFormStaticValue", "");
		}
		if (!model.containsAttribute("claimTemplateFormStaticType")) {
			model.addAttribute("claimTemplateFormStaticType", "string");
		}
		if (!model.containsAttribute("claimTemplateFormTarget")) {
			model.addAttribute("claimTemplateFormTarget", "ACCESS_TOKEN");
		}
		if (!model.containsAttribute("generatedClientSecret")) {
			model.addAttribute("generatedClientSecret", null);
		}
		if (!model.containsAttribute("editErrorMessage")) {
			model.addAttribute("editErrorMessage", null);
		}
		if (!model.containsAttribute("editStatusMessage")) {
			model.addAttribute("editStatusMessage", null);
		}
		if (!model.containsAttribute("urlsErrorMessage")) {
			model.addAttribute("urlsErrorMessage", null);
		}
		if (!model.containsAttribute("urlsStatusMessage")) {
			model.addAttribute("urlsStatusMessage", null);
		}
		if (!model.containsAttribute("authMethodErrorMessage")) {
			model.addAttribute("authMethodErrorMessage", null);
		}
		if (!model.containsAttribute("authMethodStatusMessage")) {
			model.addAttribute("authMethodStatusMessage", null);
		}
		if (!model.containsAttribute("secretErrorMessage")) {
			model.addAttribute("secretErrorMessage", null);
		}
		if (!model.containsAttribute("secretStatusMessage")) {
			model.addAttribute("secretStatusMessage", null);
		}
		if (!model.containsAttribute("credentialErrorMessage")) {
			model.addAttribute("credentialErrorMessage", null);
		}
		if (!model.containsAttribute("credentialStatusMessage")) {
			model.addAttribute("credentialStatusMessage", null);
		}
		if (!model.containsAttribute("statusUpdateMessage")) {
			model.addAttribute("statusUpdateMessage", null);
		}
		if (!model.containsAttribute("deleteErrorMessage")) {
			model.addAttribute("deleteErrorMessage", null);
		}
		if (!model.containsAttribute("openAddCredentialModal")) {
			model.addAttribute("openAddCredentialModal", false);
		}
		if (!model.containsAttribute("openRotateSecretModal")) {
			model.addAttribute("openRotateSecretModal", false);
		}
		if (!model.containsAttribute("credentialFormType")) {
			model.addAttribute("credentialFormType",
					client.usesSelfSignedTlsClientAuth()
							? OAuth2ClientCredentialType.X509_CERT.name()
							: OAuth2ClientCredentialType.PUBLIC_KEY_JWK.name());
		}
	}

	void saveOneTimeSecretFlash(
			HttpServletRequest request,
			HttpServletResponse response,
			String redirectTarget,
			String rawClientSecret
	) {
		FlashMap flashMap = RequestContextUtils.getOutputFlashMap(request);
		flashMap.put("generatedClientSecret", rawClientSecret);
		flashMap.setTargetRequestPath(redirectTarget);
		FlashMapManager flashMapManager = RequestContextUtils.getFlashMapManager(request);
		if (flashMapManager != null) {
			flashMapManager.saveOutputFlashMap(flashMap, request, response);
		}
	}

	String resolveValidationError(IllegalArgumentException ex) {
		String message = ex.getMessage() != null ? ex.getMessage() : "";
		String lower = message.toLowerCase(Locale.ROOT);
		if (lower.contains("client id must not be blank")) {
			return this.localizer.text("admin.clients.error.clientIdRequired");
		}
		if (lower.contains("client id")) {
			return this.localizer.text("admin.clients.error.clientIdInvalid");
		}
		if (lower.contains("client name")) {
			return this.localizer.text("admin.clients.error.clientNameRequired");
		}
		if (lower.contains("unsupported application type")) {
			return this.localizer.text("admin.clients.error.applicationTypeInvalid");
		}
		if (lower.contains("description")) {
			return this.localizer.text("admin.clients.error.descriptionTooLong");
		}
		if (lower.contains("switch a public client")) {
			return this.localizer.text("admin.clients.error.publicToConfidential");
		}
		if (lower.contains("cannot be combined")) {
			return this.localizer.text("admin.clients.error.authMethodConflict");
		}
		if (lower.contains("authentication method")) {
			return this.localizer.text("admin.clients.error.authMethodRequired");
		}
		if (lower.contains("client_credentials")) {
			return this.localizer.text("admin.clients.error.publicClientCredentials");
		}
		if (lower.contains("grant type")) {
			return this.localizer.text("admin.clients.error.grantTypeRequired");
		}
		if (lower.contains("pkce")) {
			return this.localizer.text("admin.clients.error.publicRequiresPkce");
		}
		if (lower.contains("at least one redirect uri")) {
			return this.localizer.text("admin.clients.error.redirectUriRequired");
		}
		if (lower.contains("redirect uri")) {
			return this.localizer.text("admin.clients.error.redirectUriInvalid");
		}
		if (lower.contains("allowed web origin")) {
			return this.localizer.text("admin.clients.error.allowedOriginInvalid");
		}
		if (lower.contains("application login uri")) {
			return this.localizer.text("admin.clients.error.applicationLoginUriInvalid");
		}
		if (lower.contains("jwk_set_url")) {
			return this.localizer.text("admin.clients.error.jwkSetUrlInvalid");
		}
		if (lower.contains("backchannel_logout_uri")) {
			return this.localizer.text("admin.clients.error.backchannelLogoutUriInvalid");
		}
		if (lower.contains("signing algorithm")) {
			return this.localizer.text("admin.clients.error.signingAlgInvalid");
		}
		if (lower.contains("subject dn")) {
			return this.localizer.text("admin.clients.error.subjectDnInvalid");
		}
		if (lower.contains("ios team id")) {
			return this.localizer.text("admin.clients.error.iosTeamIdInvalid");
		}
		if (lower.contains("ios bundle id")) {
			return this.localizer.text("admin.clients.error.iosBundleIdInvalid");
		}
		if (lower.contains("android package name")) {
			return this.localizer.text("admin.clients.error.androidPackageNameInvalid");
		}
		if (lower.contains("exceed 20 entries")) {
			return this.localizer.text("admin.clients.error.androidFingerprintsTooMany");
		}
		if (lower.contains("android sha-256 fingerprint")) {
			return this.localizer.text("admin.clients.error.androidFingerprintInvalid");
		}
		if (lower.contains("private jwk") || lower.contains("private keys are forbidden")) {
			return this.localizer.text("admin.clients.error.privateKeyForbidden");
		}
		if (lower.contains("maximum of 4")) {
			return this.localizer.text("admin.clients.error.maxCredentialsReached");
		}
		if (lower.contains("already exists") && (lower.contains("kid") || lower.contains("thumbprint"))) {
			return this.localizer.text("admin.clients.error.credentialDuplicate");
		}
		if (lower.contains("expired")) {
			return this.localizer.text("admin.clients.error.certExpired");
		}
		if (lower.contains("public jwk") || lower.contains("rsa") || lower.contains("ec curve")) {
			return this.localizer.text("admin.clients.error.jwkInvalid");
		}
		if (lower.contains("x.509 certificate")) {
			return this.localizer.text("admin.clients.error.certInvalid");
		}
		if (lower.contains("scope")) {
			return this.localizer.text("admin.clients.error.scopeInvalid");
		}
		if (lower.contains("ttl")) {
			return this.localizer.text("admin.clients.error.ttlInvalid");
		}
		if (lower.contains("public client")) {
			return this.localizer.text("admin.clients.error.publicNoSecret");
		}
		return this.localizer.text("admin.clients.error.validationFailed");
	}

	static String normalizeTab(String raw) {
		if (raw == null || raw.isBlank()) {
			return TAB_SETTINGS;
		}
		return switch (raw.trim().toLowerCase(Locale.ROOT)) {
			case TAB_URLS -> TAB_URLS;
			case TAB_CREDENTIALS -> TAB_CREDENTIALS;
			case TAB_API_ACCESS -> TAB_API_ACCESS;
			case TAB_CONNECTIONS -> TAB_CONNECTIONS;
			case TAB_CLAIM_TEMPLATES -> TAB_CLAIM_TEMPLATES;
			default -> TAB_SETTINGS;
		};
	}

	static String actorName(Authentication authentication) {
		return authentication != null ? authentication.getName() : "admin";
	}

	static boolean isHtmxRequest(String hxRequest) {
		return "true".equalsIgnoreCase(hxRequest);
	}

	static List<String> resolveCreateAuthMethods(
			String clientType,
			String authenticationMethod,
			List<String> authenticationMethods
	) {
		if (authenticationMethod != null && !authenticationMethod.isBlank()) {
			return List.of(authenticationMethod.trim());
		}
		if ("public".equalsIgnoreCase(clientType)) {
			return List.of(OAuth2ClientService.AUTH_METHOD_NONE);
		}
		if (authenticationMethods == null) {
			return List.of();
		}
		return authenticationMethods;
	}

	static OAuth2ClientSettings buildSettings(AdminClientForm form) {
		return buildSettings(form, List.of());
	}

	static OAuth2ClientSettings buildSettings(AdminClientForm form, List<ClaimTemplateRule> claimTemplates) {
		int accessTtl = parsePositiveInt(form.accessTokenTtlSeconds(), "Access token TTL");
		int refreshTtl = parsePositiveInt(form.refreshTokenTtlSeconds(), "Refresh token TTL");
		boolean usesPrivateKeyJwt = form.authenticationMethods().contains(OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT);
		boolean usesTlsClientAuth = form.authenticationMethods().contains(OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH);
		return new OAuth2ClientSettings(
				form.clientName(),
				form.authenticationMethods(),
				form.grantTypes(),
				parseLines(form.redirectUrisText()),
				parseLines(form.postLogoutRedirectUrisText()),
				parseScopes(form.scopesText()),
				form.requirePkce(),
				form.requireConsent(),
				form.includeGroupsClaim(),
				accessTtl,
				refreshTtl,
				OAuth2ApplicationType.parse(form.applicationType()),
				form.firstParty(),
				form.description(),
				parseLines(form.allowedWebOriginsText()),
				form.applicationLoginUri(),
				form.parseNonVerifiableCallbackOverride(),
				usesPrivateKeyJwt ? form.jwkSetUrl() : null,
				usesPrivateKeyJwt ? form.tokenEndpointAuthSigningAlg() : null,
				usesTlsClientAuth ? form.x509CertificateSubjectDn() : null,
				form.iosTeamId(),
				form.iosBundleId(),
				form.androidPackageName(),
				form.androidSha256FingerprintsText(),
				ClientLoginExperience.parse(form.loginExperience()),
				form.allowAnyOrgM2m(),
				form.showOrgPrompt(),
				form.backchannelLogoutUri(),
				form.backchannelLogoutSessionRequired(),
				claimTemplates != null ? claimTemplates : List.of()
		);
	}

	private static int parsePositiveInt(String raw, String fieldName) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException(fieldName + " must be positive");
		}
		try {
			int value = Integer.parseInt(raw.trim());
			if (value <= 0) {
				throw new IllegalArgumentException(fieldName + " must be positive");
			}
			return value;
		}
		catch (NumberFormatException ex) {
			throw new IllegalArgumentException(fieldName + " must be positive", ex);
		}
	}

	private static List<String> parseLines(String text) {
		if (text == null || text.isBlank()) {
			return List.of();
		}
		return Arrays.stream(text.split("\\r?\\n"))
				.map(String::trim)
				.filter(line -> !line.isEmpty())
				.toList();
	}

	private static List<String> parseScopes(String text) {
		if (text == null || text.isBlank()) {
			return List.of();
		}
		return Arrays.stream(text.split("[\\s,]+"))
				.map(String::trim)
				.filter(scope -> !scope.isEmpty())
				.toList();
	}

}
