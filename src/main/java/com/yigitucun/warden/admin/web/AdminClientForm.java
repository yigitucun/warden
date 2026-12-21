package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;

public record AdminClientForm(
		String clientId,
		String clientName,
		boolean publicClient,
		List<String> authenticationMethods,
		List<String> grantTypes,
		String redirectUrisText,
		String postLogoutRedirectUrisText,
		String scopesText,
		boolean requirePkce,
		boolean requireConsent,
		boolean includeGroupsClaim,
		String accessTokenTtlSeconds,
		String refreshTokenTtlSeconds
) {

	public AdminClientForm {
		authenticationMethods = authenticationMethods == null ? List.of() : List.copyOf(authenticationMethods);
		grantTypes = grantTypes == null ? List.of() : List.copyOf(grantTypes);
	}

	public AdminClientForm(
			String clientId,
			String clientName,
			boolean publicClient,
			List<String> authenticationMethods,
			List<String> grantTypes,
			String redirectUrisText,
			String postLogoutRedirectUrisText,
			String scopesText,
			boolean requirePkce,
			boolean requireConsent,
			String accessTokenTtlSeconds,
			String refreshTokenTtlSeconds
	) {
		this(
				clientId,
				clientName,
				publicClient,
				authenticationMethods,
				grantTypes,
				redirectUrisText,
				postLogoutRedirectUrisText,
				scopesText,
				requirePkce,
				requireConsent,
				false,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds
		);
	}

	public static AdminClientForm defaults() {
		return new AdminClientForm(
				"",
				"",
				false,
				List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
				List.of(
						OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
						OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
				),
				"",
				"",
				"openid profile email",
				true,
				false,
				false,
				String.valueOf(OAuth2Client.DEFAULT_ACCESS_TOKEN_TTL_SECONDS),
				String.valueOf(OAuth2Client.DEFAULT_REFRESH_TOKEN_TTL_SECONDS)
		);
	}

	public static AdminClientForm fromClient(OAuth2Client client) {
		return new AdminClientForm(
				client.clientId(),
				client.clientName(),
				client.isPublic(),
				client.authenticationMethods(),
				client.grantTypes(),
				String.join("\n", client.redirectUris()),
				String.join("\n", client.postLogoutRedirectUris()),
				String.join(" ", client.scopes()),
				client.requirePkce(),
				client.requireConsent(),
				client.includeGroupsClaim(),
				String.valueOf(client.accessTokenTtlSeconds()),
				String.valueOf(client.refreshTokenTtlSeconds())
		);
	}

	public boolean hasAuthMethod(String method) {
		return this.authenticationMethods.contains(method);
	}

	public boolean hasGrantType(String grantType) {
		return this.grantTypes.contains(grantType);
	}

}
