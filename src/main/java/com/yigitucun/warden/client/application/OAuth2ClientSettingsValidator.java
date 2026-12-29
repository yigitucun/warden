package com.yigitucun.warden.client.application;

import java.net.URI;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

import javax.security.auth.x500.X500Principal;

import com.yigitucun.warden.client.domain.ClaimTemplateCodec;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;

final class OAuth2ClientSettingsValidator {

	private static final Set<String> SUPPORTED_GRANT_TYPES = Set.of(
			OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
			OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN,
			OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS,
			OAuth2ClientService.GRANT_TYPE_DEVICE_CODE
	);
	private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");
	private static final Set<String> BLOCKED_REDIRECT_SCHEMES = Set.of(
			"javascript", "data", "vbscript", "file", "blob", "about",
			"ftp", "ftps", "mailto", "tel", "ws", "wss"
	);
	private static final int MAX_CLIENT_ID_LENGTH = 128;
	private static final int MAX_CLIENT_NAME_LENGTH = 255;
	private static final Pattern CLIENT_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$");
	private static final Pattern SCOPE_PATTERN = Pattern.compile("^[a-zA-Z0-9._:/-]+$");
	private static final Pattern CUSTOM_SCHEME_PATTERN = Pattern.compile("^[a-z][a-z0-9+.-]*$");

	private OAuth2ClientSettingsValidator() {
	}

	static boolean isValidClientIdSyntax(String trimmedClientId) {
		return trimmedClientId.length() <= MAX_CLIENT_ID_LENGTH
				&& CLIENT_ID_PATTERN.matcher(trimmedClientId).matches();
	}

	static String normalizeClientId(String clientId) {
		if (clientId == null || clientId.isBlank()) {
			throw new IllegalArgumentException("Client ID must not be blank");
		}
		String trimmed = clientId.trim();
		if (!isValidClientIdSyntax(trimmed)) {
			throw new IllegalArgumentException(
					"Client ID must be 1 to 128 characters and contain only letters, digits, dots, underscores, or hyphens");
		}
		return trimmed;
	}

	static ValidatedSettings validate(
			OAuth2ClientSettings settings,
			ClientJwkSetUrlValidator jwkSetUrlValidator,
			ClientBackChannelLogoutUriValidator backChannelLogoutUriValidator
	) {
		if (settings == null) {
			throw new IllegalArgumentException("Client settings must not be null");
		}
		String clientName = normalizeClientName(settings.clientName());
		String description = normalizeDescription(settings.description());
		OAuth2ApplicationType applicationType = settings.applicationType() != null
				? settings.applicationType()
				: OAuth2ApplicationType.GENERIC;
		boolean firstParty = settings.firstParty();
		boolean requireConsent = !firstParty || settings.requireConsent();

		List<String> authMethods = normalizeAuthenticationMethods(settings.authenticationMethods());
		boolean isPublic = authMethods.contains(OAuth2ClientService.AUTH_METHOD_NONE);
		boolean usesClientSecret = authMethods.contains(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC)
				|| authMethods.contains(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_POST);
		boolean usesPrivateKeyJwt = authMethods.contains(OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT);
		boolean usesTlsClientAuth = authMethods.contains(OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH);

		List<String> grantTypes = normalizeGrantTypes(settings.grantTypes(), isPublic);
		List<String> redirectUris = normalizeRedirectUris(settings.redirectUris(), "Redirect URI");
		List<String> postLogoutRedirectUris = normalizeRedirectUris(
				settings.postLogoutRedirectUris(), "Post-logout redirect URI");
		List<String> allowedWebOrigins = normalizeAllowedWebOrigins(settings.allowedWebOrigins());
		String applicationLoginUri = normalizeApplicationLoginUri(settings.applicationLoginUri());
		String backchannelLogoutUri = normalizeOptionalBackChannelLogoutUri(
				settings.backchannelLogoutUri(), backChannelLogoutUriValidator);
		List<String> scopes = normalizeScopes(settings.scopes());

		String jwkSetUrl = normalizeOptionalJwkSetUrl(settings.jwkSetUrl(), jwkSetUrlValidator);
		String signingAlg = normalizeSigningAlgorithm(settings.tokenEndpointAuthSigningAlg(), usesPrivateKeyJwt);
		String x509SubjectDn = normalizeSubjectDn(settings.x509CertificateSubjectDn(), usesTlsClientAuth);
		ClientApplicationIdsValidator.NormalizedApplicationIds appIds = ClientApplicationIdsValidator.validate(
				settings.iosTeamId(),
				settings.iosBundleId(),
				settings.androidPackageName(),
				settings.androidSha256Fingerprints()
		);

		if (isPublic && !settings.requirePkce()) {
			throw new IllegalArgumentException("Public clients must require PKCE");
		}
		if (settings.accessTokenTtlSeconds() <= 0) {
			throw new IllegalArgumentException("Access token TTL must be positive");
		}
		if (settings.refreshTokenTtlSeconds() <= 0) {
			throw new IllegalArgumentException("Refresh token TTL must be positive");
		}

		ClientLoginExperience loginExperience = settings.loginExperience() != null
				? settings.loginExperience()
				: ClientLoginExperience.INDIVIDUALS;
		boolean allowAnyOrgM2m = settings.allowAnyOrgM2m()
				&& grantTypes.contains(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS);
		if (settings.allowAnyOrgM2m() && !grantTypes.contains(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS)) {
			throw new IllegalArgumentException(
					"Client must support client_credentials grant to enable Any Organization M2M access");
		}
		boolean showOrgPrompt = loginExperience != ClientLoginExperience.INDIVIDUALS && settings.showOrgPrompt();
		List<ClaimTemplateRule> claimTemplates = ClaimTemplateValidator.validate(settings.claimTemplates());
		String claimTemplatesJson = ClaimTemplateCodec.toJson(claimTemplates);

		return new ValidatedSettings(
				clientName,
				authMethods,
				grantTypes,
				redirectUris,
				postLogoutRedirectUris,
				scopes,
				settings.requirePkce(),
				requireConsent,
				settings.includeGroupsClaim(),
				settings.accessTokenTtlSeconds(),
				settings.refreshTokenTtlSeconds(),
				applicationType,
				firstParty,
				description,
				allowedWebOrigins,
				applicationLoginUri,
				settings.nonVerifiableCallbackOverride(),
				jwkSetUrl,
				signingAlg,
				x509SubjectDn,
				appIds.iosTeamId(),
				appIds.iosBundleId(),
				appIds.androidPackageName(),
				appIds.androidSha256Fingerprints(),
				loginExperience,
				allowAnyOrgM2m,
				showOrgPrompt,
				backchannelLogoutUri,
				settings.backchannelLogoutSessionRequired(),
				claimTemplates,
				claimTemplatesJson,
				isPublic,
				usesClientSecret
		);
	}

	private static String normalizeClientName(String clientName) {
		if (clientName == null || clientName.isBlank()) {
			throw new IllegalArgumentException("Client name must not be blank");
		}
		String trimmed = clientName.trim();
		if (trimmed.length() > MAX_CLIENT_NAME_LENGTH) {
			throw new IllegalArgumentException("Client name must not exceed " + MAX_CLIENT_NAME_LENGTH + " characters");
		}
		return trimmed;
	}

	private static String normalizeDescription(String description) {
		if (description == null || description.isBlank()) {
			return null;
		}
		String trimmed = description.trim();
		if (trimmed.length() > OAuth2Client.MAX_DESCRIPTION_LENGTH) {
			throw new IllegalArgumentException(
					"Description must not exceed " + OAuth2Client.MAX_DESCRIPTION_LENGTH + " characters");
		}
		return trimmed;
	}

	private static List<String> normalizeAuthenticationMethods(List<String> methods) {
		if (methods == null || methods.isEmpty()) {
			throw new IllegalArgumentException("At least one authentication method is required");
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String method : methods) {
			if (method == null || method.isBlank()) {
				throw new IllegalArgumentException("Authentication method must not be blank");
			}
			String trimmed = method.trim().toLowerCase(Locale.ROOT);
			if (!OAuth2ClientService.SUPPORTED_AUTH_METHODS.contains(trimmed)) {
				throw new IllegalArgumentException("Unsupported authentication method: " + trimmed);
			}
			normalized.add(trimmed);
		}
		if (normalized.contains(OAuth2ClientService.AUTH_METHOD_NONE) && normalized.size() > 1) {
			throw new IllegalArgumentException(
					"Public authentication method 'none' cannot be combined with confidential methods");
		}
		return List.copyOf(normalized);
	}

	private static List<String> normalizeGrantTypes(List<String> grantTypes, boolean isPublic) {
		if (grantTypes == null || grantTypes.isEmpty()) {
			throw new IllegalArgumentException("At least one grant type is required");
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String grantType : grantTypes) {
			if (grantType == null || grantType.isBlank()) {
				throw new IllegalArgumentException("Grant type must not be blank");
			}
			String trimmed = grantType.trim().toLowerCase(Locale.ROOT);
			if (!SUPPORTED_GRANT_TYPES.contains(trimmed)) {
				throw new IllegalArgumentException("Unsupported grant type: " + trimmed);
			}
			normalized.add(trimmed);
		}
		if (isPublic && normalized.contains(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS)) {
			throw new IllegalArgumentException("Public clients cannot use client_credentials grant type");
		}
		return List.copyOf(normalized);
	}

	private static List<String> normalizeRedirectUris(List<String> uris, String fieldName) {
		if (uris == null || uris.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String rawUri : uris) {
			normalized.add(validateRedirectUri(rawUri, fieldName));
		}
		return List.copyOf(normalized);
	}

	private static String validateRedirectUri(String rawUri, String fieldName) {
		if (rawUri == null || rawUri.isBlank()) {
			throw new IllegalArgumentException(fieldName + " must not be blank");
		}
		String trimmed = rawUri.trim();
		if (trimmed.contains("*")) {
			throw new IllegalArgumentException(fieldName + " must not contain wildcards: " + trimmed);
		}
		URI uri;
		try {
			uri = URI.create(trimmed);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException(fieldName + " is not a valid URI: " + trimmed, ex);
		}
		if (!uri.isAbsolute()) {
			throw new IllegalArgumentException(fieldName + " must be an absolute URI: " + trimmed);
		}
		if (uri.getRawFragment() != null) {
			throw new IllegalArgumentException(fieldName + " must not contain a fragment: " + trimmed);
		}
		if (uri.getRawUserInfo() != null) {
			throw new IllegalArgumentException(fieldName + " must not contain user info: " + trimmed);
		}
		String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
		if (BLOCKED_REDIRECT_SCHEMES.contains(scheme)) {
			throw new IllegalArgumentException(fieldName + " uses a disallowed scheme: " + trimmed);
		}
		if ("https".equals(scheme)) {
			String host = uri.getHost();
			if (host == null || host.isBlank()) {
				throw new IllegalArgumentException(fieldName + " must include a valid host: " + trimmed);
			}
			return trimmed;
		}
		if ("http".equals(scheme)) {
			String host = uri.getHost();
			if (host != null && !host.isBlank() && LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT))) {
				return trimmed;
			}
			throw new IllegalArgumentException(
					fieldName + " must use https or http loopback (localhost, 127.0.0.1, [::1]): " + trimmed);
		}
		if (CUSTOM_SCHEME_PATTERN.matcher(scheme).matches()) {
			String ssp = uri.getRawSchemeSpecificPart();
			if (ssp == null || ssp.isBlank()) {
				throw new IllegalArgumentException(fieldName + " is not a valid custom-scheme URI: " + trimmed);
			}
			return trimmed;
		}
		throw new IllegalArgumentException(
				fieldName + " must use https, http loopback, or a valid custom scheme: " + trimmed);
	}

	private static List<String> normalizeAllowedWebOrigins(List<String> origins) {
		if (origins == null || origins.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String rawOrigin : origins) {
			normalized.add(validateOrigin(rawOrigin));
		}
		return List.copyOf(normalized);
	}

	private static String validateOrigin(String rawOrigin) {
		if (rawOrigin == null || rawOrigin.isBlank()) {
			throw new IllegalArgumentException("Allowed web origin must not be blank");
		}
		String trimmed = rawOrigin.trim();
		if (trimmed.contains("*")) {
			throw new IllegalArgumentException("Allowed web origin must not contain wildcards: " + trimmed);
		}
		URI uri;
		try {
			uri = URI.create(trimmed);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Allowed web origin is not a valid URI: " + trimmed, ex);
		}
		if (!uri.isAbsolute() || uri.getRawUserInfo() != null || uri.getRawFragment() != null || uri.getRawQuery() != null) {
			throw new IllegalArgumentException(
					"Allowed web origin must be an exact origin without query, fragment, or userinfo: " + trimmed);
		}
		String path = uri.getRawPath();
		if (path != null && !path.isEmpty() && !"/".equals(path)) {
			throw new IllegalArgumentException("Allowed web origin must not include a path: " + trimmed);
		}
		String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			throw new IllegalArgumentException("Allowed web origin must include a valid host: " + trimmed);
		}
		if ("http".equals(scheme) && !LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT))) {
			throw new IllegalArgumentException("Allowed web origin must use https or http loopback: " + trimmed);
		}
		if (!"https".equals(scheme) && !"http".equals(scheme)) {
			throw new IllegalArgumentException("Allowed web origin must use https or http loopback: " + trimmed);
		}
		int port = uri.getPort();
		if (port != -1 && (port < 1 || port > 65535)) {
			throw new IllegalArgumentException("Allowed web origin contains an invalid port: " + trimmed);
		}
		String lowerHost = host.toLowerCase(Locale.ROOT);
		return port == -1
				? scheme + "://" + lowerHost
				: scheme + "://" + lowerHost + ":" + port;
	}

	private static String normalizeApplicationLoginUri(String rawUri) {
		if (rawUri == null || rawUri.isBlank()) {
			return null;
		}
		String trimmed = rawUri.trim();
		if (trimmed.contains("*")) {
			throw new IllegalArgumentException("Application login URI must not contain wildcards");
		}
		URI uri;
		try {
			uri = URI.create(trimmed);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Application login URI is not a valid URI", ex);
		}
		if (!uri.isAbsolute() || uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
			throw new IllegalArgumentException("Application login URI must be an absolute URI without userinfo or fragment");
		}
		String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			throw new IllegalArgumentException("Application login URI must include a valid host");
		}
		if ("https".equals(scheme)) {
			return trimmed;
		}
		if ("http".equals(scheme) && LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT))) {
			return trimmed;
		}
		throw new IllegalArgumentException("Application login URI must use https or http loopback");
	}

	private static String normalizeOptionalJwkSetUrl(String rawUrl, ClientJwkSetUrlValidator validator) {
		if (rawUrl == null || rawUrl.isBlank()) {
			return null;
		}
		return validator.validateForSave(rawUrl);
	}

	private static String normalizeOptionalBackChannelLogoutUri(
			String rawUrl,
			ClientBackChannelLogoutUriValidator validator
	) {
		if (rawUrl == null || rawUrl.isBlank()) {
			return null;
		}
		return validator.validateForSave(rawUrl);
	}

	private static String normalizeSigningAlgorithm(String rawAlg, boolean usesPrivateKeyJwt) {
		if (rawAlg == null || rawAlg.isBlank()) {
			return usesPrivateKeyJwt ? "RS256" : null;
		}
		String normalized = rawAlg.trim().toUpperCase(Locale.ROOT);
		if (!OAuth2ClientService.SUPPORTED_SIGNING_ALGORITHMS.contains(normalized)) {
			throw new IllegalArgumentException(
					"Unsupported token endpoint signing algorithm: " + rawAlg
							+ " (only asymmetric RS/PS/ES algorithms are allowed)");
		}
		return normalized;
	}

	private static String normalizeSubjectDn(String rawSubjectDn, boolean usesTlsClientAuth) {
		if (rawSubjectDn == null || rawSubjectDn.isBlank()) {
			if (usesTlsClientAuth) {
				throw new IllegalArgumentException("X.509 certificate Subject DN is required for tls_client_auth");
			}
			return null;
		}
		try {
			return new X500Principal(rawSubjectDn.trim()).getName();
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("Invalid X.509 certificate Subject DN syntax", ex);
		}
	}

	private static List<String> normalizeScopes(List<String> scopes) {
		if (scopes == null || scopes.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<String> normalized = new LinkedHashSet<>();
		for (String scope : scopes) {
			if (scope == null || scope.isBlank()) {
				throw new IllegalArgumentException("Scope must not be blank");
			}
			String trimmed = scope.trim();
			if (!SCOPE_PATTERN.matcher(trimmed).matches()) {
				throw new IllegalArgumentException("Invalid scope value: " + trimmed);
			}
			normalized.add(trimmed);
		}
		return List.copyOf(normalized);
	}

	record ValidatedSettings(
			String clientName,
			List<String> authenticationMethods,
			List<String> grantTypes,
			List<String> redirectUris,
			List<String> postLogoutRedirectUris,
			List<String> scopes,
			boolean requirePkce,
			boolean requireConsent,
			boolean includeGroupsClaim,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds,
			OAuth2ApplicationType applicationType,
			boolean firstParty,
			String description,
			List<String> allowedWebOrigins,
			String applicationLoginUri,
			Boolean nonVerifiableCallbackOverride,
			String jwkSetUrl,
			String tokenEndpointAuthSigningAlg,
			String x509CertificateSubjectDn,
			String iosTeamId,
			String iosBundleId,
			String androidPackageName,
			String androidSha256Fingerprints,
			ClientLoginExperience loginExperience,
			boolean allowAnyOrgM2m,
			boolean showOrgPrompt,
			String backchannelLogoutUri,
			boolean backchannelLogoutSessionRequired,
			List<ClaimTemplateRule> claimTemplates,
			String claimTemplatesJson,
			boolean isPublic,
			boolean usesClientSecret
	) {
	}

}
