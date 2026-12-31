package com.yigitucun.warden.scim.application;

import com.yigitucun.warden.scim.domain.ScimToken;

/**
 * Result of creating a new SCIM 2.0 bearer token.
 * The {@code rawToken} is returned exactly once and never persisted in plaintext.
 */
public record ScimTokenCreated(
		ScimToken token,
		String rawToken
) {

	@Override
	public String toString() {
		return "ScimTokenCreated[token=" + token + ", rawToken=[REDACTED]]";
	}

}
