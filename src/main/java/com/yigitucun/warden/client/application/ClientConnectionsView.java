package com.yigitucun.warden.client.application;

import java.util.List;

import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.idp.domain.IdentityProvider;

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
			IdentityProvider provider,
			boolean realmEnabled,
			boolean clientEnabled,
			boolean effectiveEnabled
	) {
	}

}
