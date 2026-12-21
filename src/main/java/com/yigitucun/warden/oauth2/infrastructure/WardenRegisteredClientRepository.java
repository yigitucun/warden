package com.yigitucun.warden.oauth2.infrastructure;

import java.time.Duration;
import java.util.UUID;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.realm.application.RealmContext;
import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Repository;
import org.springframework.util.Assert;

@Repository
public class WardenRegisteredClientRepository implements RegisteredClientRepository {

	public static final String SETTING_INCLUDE_GROUPS_CLAIM = "warden.client.include-groups-claim";

	private final OAuth2ClientService clientService;

	public WardenRegisteredClientRepository(OAuth2ClientService clientService) {
		this.clientService = clientService;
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
				.map(WardenRegisteredClientRepository::toRegisteredClient)
				.orElse(null);
	}

	@Override
	public @Nullable RegisteredClient findByClientId(String clientId) {
		Assert.hasText(clientId, "clientId cannot be empty");
		UUID realmId = RealmContext.current().id();
		return clientService.findByClientId(realmId, clientId)
				.filter(OAuth2Client::enabled)
				.map(WardenRegisteredClientRepository::toRegisteredClient)
				.orElse(null);
	}

	private static RegisteredClient toRegisteredClient(OAuth2Client client) {
		RegisteredClient.Builder builder = RegisteredClient.withId(client.id().toString())
				.clientId(client.clientId())
				.clientIdIssuedAt(client.createdAt())
				.clientName(client.clientName());

		if (client.clientSecretHash() != null) {
			builder.clientSecret(client.clientSecretHash());
		}

		for (String method : client.authenticationMethods()) {
			builder.clientAuthenticationMethod(resolveAuthenticationMethod(method));
		}

		for (String grantType : client.grantTypes()) {
			builder.authorizationGrantType(resolveGrantType(grantType));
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

		builder.clientSettings(ClientSettings.builder()
				.requireProofKey(client.requirePkce())
				.requireAuthorizationConsent(client.requireConsent())
				.setting(SETTING_INCLUDE_GROUPS_CLAIM, client.includeGroupsClaim())
				.build());

		builder.tokenSettings(TokenSettings.builder()
				.accessTokenTimeToLive(Duration.ofSeconds(client.accessTokenTtlSeconds()))
				.refreshTokenTimeToLive(Duration.ofSeconds(client.refreshTokenTtlSeconds()))
				.reuseRefreshTokens(false)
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
