package com.yigitucun.warden.client.application;

import java.util.List;
import java.util.UUID;

public record EffectiveClientConnections(
		UUID registeredClientId,
		String clientId,
		boolean passwordAllowed,
		boolean passkeyAllowed,
		List<ClientIdentityProviderSummary> allowedIdentityProviders
) {

	public EffectiveClientConnections {
		allowedIdentityProviders = allowedIdentityProviders == null
				? List.of()
				: List.copyOf(allowedIdentityProviders);
	}

	public boolean hasAnyAllowedConnection() {
		return this.passwordAllowed || this.passkeyAllowed || !this.allowedIdentityProviders.isEmpty();
	}

	public boolean isIdentityProviderAllowed(UUID idpId) {
		if (idpId == null) {
			return false;
		}
		for (ClientIdentityProviderSummary provider : this.allowedIdentityProviders) {
			if (idpId.equals(provider.id())) {
				return true;
			}
		}
		return false;
	}

}
