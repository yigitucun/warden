package com.yigitucun.warden.client.application;

import java.util.List;

import com.yigitucun.warden.client.domain.OAuth2Client;

public record ClientConnectionsView(
		OAuth2Client client,
		boolean passwordRealmEnabled,
		boolean passwordClientEnabled,
		boolean passwordEffectiveEnabled,
		boolean passkeyRealmEnabled,
		boolean passkeyClientEnabled,
		boolean passkeyEffectiveEnabled,
		List<ClientIdentityProviderConnectionView> identityProviders
) {

	public ClientConnectionsView {
		identityProviders = identityProviders == null ? List.of() : List.copyOf(identityProviders);
	}

	public record ClientIdentityProviderConnectionView(
			ClientIdentityProviderSummary provider,
			boolean realmEnabled,
			boolean clientEnabled,
			boolean effectiveEnabled
	) {
	}

}
