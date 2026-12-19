package com.yigitucun.warden.admin.web;

import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;

public record AdminIdentityProviderForm(
		String providerType,
		String displayName,
		boolean enabled,
		String clientId,
		String scopes,
		boolean autoCreateUsers
) {

	public static AdminIdentityProviderForm defaultsFor(IdentityProviderType type) {
		return new AdminIdentityProviderForm(
				type.name(),
				type.defaultDisplayName(),
				true,
				"",
				type.defaultScopes(),
				true
		);
	}

	public static AdminIdentityProviderForm fromProvider(IdentityProvider provider) {
		return new AdminIdentityProviderForm(
				provider.providerType().name(),
				provider.displayName(),
				provider.enabled(),
				provider.clientId(),
				provider.scopes(),
				provider.autoCreateUsers()
		);
	}

}
