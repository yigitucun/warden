package com.yigitucun.warden.organization.application;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.organization.domain.Organization;

public record OrganizationConnectionsView(
		Organization organization,
		UUID passwordConnectionId,
		boolean passwordConfigured,
		boolean passwordEnabled,
		boolean passwordEffectiveEnabled,
		UUID passkeyConnectionId,
		boolean passkeyConfigured,
		boolean passkeyRealmEnabled,
		boolean passkeyEnabled,
		boolean passkeyEffectiveEnabled,
		List<OrganizationIdpConnectionView> identityProviders,
		List<IdentityProvider> availableIdentityProviders
) {

	public OrganizationConnectionsView {
		identityProviders = identityProviders == null ? List.of() : List.copyOf(identityProviders);
		availableIdentityProviders = availableIdentityProviders == null ? List.of() : List.copyOf(availableIdentityProviders);
	}

	public boolean hasAnyEffectiveConnection() {
		if (this.passwordEffectiveEnabled || this.passkeyEffectiveEnabled) {
			return true;
		}
		for (OrganizationIdpConnectionView idp : this.identityProviders) {
			if (idp.effectiveEnabled()) {
				return true;
			}
		}
		return false;
	}

	public record OrganizationIdpConnectionView(
			UUID connectionId,
			IdentityProvider identityProvider,
			boolean realmEnabled,
			boolean enabled,
			boolean effectiveEnabled
	) {
	}

}
