package com.yigitucun.warden.client.application;

import java.util.List;

public record OAuth2ClientSettings(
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
		int refreshTokenTtlSeconds
) {

	public OAuth2ClientSettings(
			String clientName,
			List<String> authenticationMethods,
			List<String> grantTypes,
			List<String> redirectUris,
			List<String> postLogoutRedirectUris,
			List<String> scopes,
			boolean requirePkce,
			boolean requireConsent,
			int accessTokenTtlSeconds,
			int refreshTokenTtlSeconds
	) {
		this(
				clientName,
				authenticationMethods,
				grantTypes,
				redirectUris,
				postLogoutRedirectUris,
				scopes,
				requirePkce,
				requireConsent,
				false,
				accessTokenTtlSeconds,
				refreshTokenTtlSeconds
		);
	}

}
