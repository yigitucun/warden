package com.yigitucun.warden.oauth2.infrastructure;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

import com.yigitucun.warden.client.application.OAuth2ClientCredentialService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Repository;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

@Repository
public class WardenRegisteredClientRepository implements RegisteredClientRepository {

	public static final String SETTING_INCLUDE_GROUPS_CLAIM = "warden.client.include-groups-claim";
	public static final String SETTING_CLAIM_TEMPLATES_JSON = "warden.client.claim-templates-json";

	private final OAuth2ClientService clientService;
	private final @Nullable OAuth2ClientCredentialService credentialService;

	@Autowired
	public WardenRegisteredClientRepository(
			OAuth2ClientService clientService,
			OAuth2ClientCredentialService credentialService
	) {
		this.clientService = clientService;
		this.credentialService = credentialService;
	}

	public WardenRegisteredClientRepository(OAuth2ClientService clientService) {
		this(clientService, null);
	}

	@Override
	public void save(RegisteredClient registeredClient) {
		throw new UnsupportedOperationException("Use OAuth2ClientService to manage OAuth2 clients");
	}

	@Override
	public @Nullable RegisteredClient findById(String id) {
		Assert.hasText(id, "id cannot be empty");
		UUID uuid = parseUuid(id);
		if (uuid == null) {
			return null;
		}
		UUID realmId = RealmContext.current().id();
		return clientService.findById(realmId, uuid)
				.filter(OAuth2Client::enabled)
				.map(this::toRegisteredClient)
				.filter(Objects::nonNull)
				.orElse(null);
	}

	@Override
	public @Nullable RegisteredClient findByClientId(String clientId) {
		Assert.hasText(clientId, "clientId cannot be empty");
		UUID realmId = RealmContext.current().id();
		return clientService.findByClientId(realmId, clientId)
				.filter(OAuth2Client::enabled)
				.map(this::toRegisteredClient)
				.filter(Objects::nonNull)
				.orElse(null);
	}

	private @Nullable RegisteredClient toRegisteredClient(OAuth2Client client) {
		boolean hasRedirectUris = !client.redirectUris().isEmpty();
		boolean hasExecutableGrant = false;
		RegisteredClient.Builder builder = RegisteredClient.withId(client.id().toString())
				.clientId(client.clientId())
				.clientIdIssuedAt(client.createdAt())
				.clientName(client.clientName());

		if (client.usesClientSecret()) {
			if (this.credentialService != null
					&& this.credentialService.hasAnySecretCredentials(client.realmId(), client.id())) {
				List<String> activeHashes = this.credentialService
						.findActiveSecrets(client.realmId(), client.id())
						.stream()
						.map(OAuth2ClientCredential::secretHash)
						.toList();
				builder.clientSecret(ClientSecretMultiHashPasswordEncoder.encodeMulti(activeHashes));
			}
			else if (client.clientSecretHash() != null) {
				builder.clientSecret(client.clientSecretHash());
			}
		}

		for (String method : client.authenticationMethods()) {
			builder.clientAuthenticationMethod(resolveAuthenticationMethod(method));
		}

		for (String grantType : client.grantTypes()) {
			if (OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE.equals(grantType) && !hasRedirectUris) {
				continue;
			}
			AuthorizationGrantType resolvedGrant = resolveGrantType(grantType);
			builder.authorizationGrantType(resolvedGrant);
			if (!AuthorizationGrantType.REFRESH_TOKEN.equals(resolvedGrant)) {
				hasExecutableGrant = true;
			}
		}
		if (!hasExecutableGrant) {
			return null;
		}

		for (String redirectUri : client.redirectUris()) {
			builder.redirectUri(redirectUri);
		}

		for (String postLogoutRedirectUri : client.postLogoutRedirectUris()) {
			builder.postLogoutRedirectUri(postLogoutRedirectUri);
		}

		for (String scope : client.scopes()) {
			builder.scope(scope);
		}

		ClientSettings.Builder clientSettingsBuilder = ClientSettings.builder()
				.requireProofKey(client.requirePkce())
				.requireAuthorizationConsent(client.requireConsent())
				.setting(SETTING_INCLUDE_GROUPS_CLAIM, client.includeGroupsClaim())
				.setting(SETTING_CLAIM_TEMPLATES_JSON, client.claimTemplatesJson());

		if (StringUtils.hasText(client.jwkSetUrl())) {
			clientSettingsBuilder.jwkSetUrl(client.jwkSetUrl());
		}
		if (StringUtils.hasText(client.tokenEndpointAuthSigningAlg())) {
			SignatureAlgorithm alg = SignatureAlgorithm.from(client.tokenEndpointAuthSigningAlg());
			if (alg != null) {
				clientSettingsBuilder.tokenEndpointAuthenticationSigningAlgorithm(alg);
			}
		}
		else if (client.usesPrivateKeyJwt()) {
			clientSettingsBuilder.tokenEndpointAuthenticationSigningAlgorithm(SignatureAlgorithm.RS256);
		}
		if (StringUtils.hasText(client.x509CertificateSubjectDn())) {
			clientSettingsBuilder.x509CertificateSubjectDN(client.x509CertificateSubjectDn());
		}

		builder.clientSettings(clientSettingsBuilder.build());

		int deviceCodeTtlSeconds = RealmContext.currentOptional()
				.map(Realm::deviceCodeTtlSeconds)
				.orElse(Realm.DEFAULT_DEVICE_CODE_TTL_SECONDS);
		builder.tokenSettings(TokenSettings.builder()
				.accessTokenTimeToLive(Duration.ofSeconds(client.accessTokenTtlSeconds()))
				.refreshTokenTimeToLive(Duration.ofSeconds(client.refreshTokenTtlSeconds()))
				.deviceCodeTimeToLive(Duration.ofSeconds(deviceCodeTtlSeconds))
				.reuseRefreshTokens(false)
				.x509CertificateBoundAccessTokens(client.usesMtls())
				.build());

		return builder.build();
	}

	private static ClientAuthenticationMethod resolveAuthenticationMethod(String method) {
		return switch (method) {
			case OAuth2ClientService.AUTH_METHOD_NONE -> ClientAuthenticationMethod.NONE;
			case OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC ->
					ClientAuthenticationMethod.CLIENT_SECRET_BASIC;
			case OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_POST ->
					ClientAuthenticationMethod.CLIENT_SECRET_POST;
			case OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT ->
					ClientAuthenticationMethod.PRIVATE_KEY_JWT;
			case OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH ->
					ClientAuthenticationMethod.TLS_CLIENT_AUTH;
			case OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH ->
					ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH;
			default -> new ClientAuthenticationMethod(method);
		};
	}

	private static AuthorizationGrantType resolveGrantType(String grantType) {
		return switch (grantType) {
			case OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE -> AuthorizationGrantType.AUTHORIZATION_CODE;
			case OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN -> AuthorizationGrantType.REFRESH_TOKEN;
			case OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS -> AuthorizationGrantType.CLIENT_CREDENTIALS;
			case OAuth2ClientService.GRANT_TYPE_DEVICE_CODE -> AuthorizationGrantType.DEVICE_CODE;
			default -> new AuthorizationGrantType(grantType);
		};
	}

	private static @Nullable UUID parseUuid(String value) {
		try {
			return UUID.fromString(value);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

}
