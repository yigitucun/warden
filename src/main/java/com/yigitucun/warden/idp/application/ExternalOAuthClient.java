package com.yigitucun.warden.idp.application;

import com.yigitucun.warden.idp.domain.IdentityProvider;

public interface ExternalOAuthClient {

	ExternalUserProfile exchangeCodeForProfile(
			IdentityProvider provider,
			String clientSecret,
			String code,
			String redirectUri,
			String expectedNonce,
			String codeVerifier
	);

}
