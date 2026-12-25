package com.yigitucun.warden.client.application;

import java.util.ArrayList;
import java.util.List;

import com.yigitucun.warden.client.application.ClientConnectionsView.ClientIdentityProviderConnectionView;
import com.yigitucun.warden.idp.domain.IdentityProviderType;

public final class ClientConnectionCategorizer {

	private ClientConnectionCategorizer() {
	}

	public enum IdentityProviderCategory {
		SOCIAL,
		ENTERPRISE
	}

	public record CategorizedIdentityProviders(
			List<ClientIdentityProviderConnectionView> social,
			List<ClientIdentityProviderConnectionView> enterprise
	) {

		public CategorizedIdentityProviders {
			social = social == null ? List.of() : List.copyOf(social);
			enterprise = enterprise == null ? List.of() : List.copyOf(enterprise);
		}

	}

	public static IdentityProviderCategory categoryOf(IdentityProviderType type) {
		if (type == null) {
			throw new IllegalArgumentException("Identity provider type must not be null");
		}
		return switch (type) {
			case GOOGLE, GITHUB, MICROSOFT, DISCORD, GITLAB, LINKEDIN, FACEBOOK, X -> IdentityProviderCategory.SOCIAL;
			case OIDC, OAUTH2 -> IdentityProviderCategory.ENTERPRISE;
		};
	}

	public static CategorizedIdentityProviders categorize(List<ClientIdentityProviderConnectionView> providers) {
		if (providers == null || providers.isEmpty()) {
			return new CategorizedIdentityProviders(List.of(), List.of());
		}
		List<ClientIdentityProviderConnectionView> social = new ArrayList<>();
		List<ClientIdentityProviderConnectionView> enterprise = new ArrayList<>();
		for (ClientIdentityProviderConnectionView connection : providers) {
			switch (categoryOf(connection.provider().providerType())) {
				case SOCIAL -> social.add(connection);
				case ENTERPRISE -> enterprise.add(connection);
			}
		}
		return new CategorizedIdentityProviders(social, enterprise);
	}

}
