package com.yigitucun.warden.client.application;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.client.application.ClientConnectionCategorizer.CategorizedIdentityProviders;
import com.yigitucun.warden.client.application.ClientConnectionCategorizer.IdentityProviderCategory;
import com.yigitucun.warden.client.application.ClientConnectionsView.ClientIdentityProviderConnectionView;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClientConnectionCategorizerTest {

	@Test
	void mapsEveryIdentityProviderTypeToExpectedCategory() {
		for (IdentityProviderType type : IdentityProviderType.values()) {
			IdentityProviderCategory expected = switch (type) {
				case GOOGLE, GITHUB, MICROSOFT, DISCORD, GITLAB, LINKEDIN, FACEBOOK, X -> IdentityProviderCategory.SOCIAL;
				case OIDC, OAUTH2 -> IdentityProviderCategory.ENTERPRISE;
			};
			assertThat(ClientConnectionCategorizer.categoryOf(type))
					.as("category for %s", type)
					.isEqualTo(expected);
		}
	}

	@Test
	void rejectsNullIdentityProviderType() {
		assertThatThrownBy(() -> ClientConnectionCategorizer.categoryOf(null))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessage("Identity provider type must not be null");
	}

	@Test
	void categorizesNullAndEmptyListsAsEmpty() {
		CategorizedIdentityProviders fromNull = ClientConnectionCategorizer.categorize(null);
		assertThat(fromNull.social()).isEmpty();
		assertThat(fromNull.enterprise()).isEmpty();

		CategorizedIdentityProviders fromEmpty = ClientConnectionCategorizer.categorize(List.of());
		assertThat(fromEmpty.social()).isEmpty();
		assertThat(fromEmpty.enterprise()).isEmpty();
	}

	@Test
	void partitionsMixedListPreservingOrderAndExactConnectionObjects() {
		ClientIdentityProviderConnectionView oidc = connection(IdentityProviderType.OIDC, "corp-oidc", true, false, false);
		ClientIdentityProviderConnectionView google = connection(IdentityProviderType.GOOGLE, "google", true, true, true);
		ClientIdentityProviderConnectionView github = connection(IdentityProviderType.GITHUB, "github", false, true, false);
		ClientIdentityProviderConnectionView oauth2 = connection(IdentityProviderType.OAUTH2, "partner-oauth2", true, true, true);
		ClientIdentityProviderConnectionView discord = connection(IdentityProviderType.DISCORD, "discord", true, true, true);

		CategorizedIdentityProviders result = ClientConnectionCategorizer.categorize(
				List.of(oidc, google, github, oauth2, discord)
		);

		assertThat(result.social()).containsExactly(google, github, discord);
		assertThat(result.social().get(0)).isSameAs(google);
		assertThat(result.social().get(1)).isSameAs(github);
		assertThat(result.social().get(2)).isSameAs(discord);

		assertThat(result.enterprise()).containsExactly(oidc, oauth2);
		assertThat(result.enterprise().get(0)).isSameAs(oidc);
		assertThat(result.enterprise().get(1)).isSameAs(oauth2);
	}

	private static ClientIdentityProviderConnectionView connection(
			IdentityProviderType type,
			String alias,
			boolean realmEnabled,
			boolean clientEnabled,
			boolean effectiveEnabled
	) {
		Instant now = Instant.parse("2026-01-01T00:00:00Z");
		IdentityProvider provider = new IdentityProvider(
				UUID.randomUUID(),
				UUID.randomUUID(),
				type,
				alias,
				type.defaultDisplayName(),
				realmEnabled,
				"client-id",
				"encrypted-secret",
				type.defaultScopes(),
				true,
				now,
				now
		);
		return new ClientIdentityProviderConnectionView(provider, realmEnabled, clientEnabled, effectiveEnabled);
	}

}
