package com.yigitucun.warden.scim.domain;

import java.util.UUID;

import org.jspecify.annotations.Nullable;

/**
 * Authenticated SCIM 2.0 bearer-token principal bound to a validated realm and optional organization.
 */
public record ScimPrincipal(
		UUID tokenId,
		UUID realmId,
		@Nullable UUID organizationId,
		String tokenName
) {

	public boolean isOrganizationScoped() {
		return this.organizationId != null;
	}

	public String actorLabel() {
		String raw = "scim:" + (this.tokenName != null ? this.tokenName : this.tokenId);
		return raw.length() <= 128 ? raw : raw.substring(0, 128);
	}

}
