package com.yigitucun.warden.client.application;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import com.yigitucun.warden.client.application.ClientConnectionsView.ClientIdentityProviderConnectionView;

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

	public static IdentityProviderCategory categoryOf(String providerType) {
		if (providerType == null || providerType.isBlank()) {
			throw new IllegalArgumentException("Identity provider type must not be null");
		}
		return switch (providerType.trim().toUpperCase(Locale.ROOT)) {
			case "GOOGLE", "GITHUB", "MICROSOFT", "DISCORD", "GITLAB", "LINKEDIN", "FACEBOOK", "X" ->
					IdentityProviderCategory.SOCIAL;
			case "OIDC", "OAUTH2" -> IdentityProviderCategory.ENTERPRISE;
			default -> throw new IllegalArgumentException("Unsupported identity provider type: " + providerType);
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
