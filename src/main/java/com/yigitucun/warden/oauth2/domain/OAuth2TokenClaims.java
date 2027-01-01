package com.yigitucun.warden.oauth2.domain;

/**
 * Standard Warden OAuth2 JWT claim names shared across protocol and API validation layers.
 */
public final class OAuth2TokenClaims {

	public static final String CLIENT_ID_CLAIM = "client_id";
	public static final String GRANT_TYPE_CLAIM = "grant_type";

	private OAuth2TokenClaims() {
	}

}
