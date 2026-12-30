package com.yigitucun.warden.organization.application;

import java.util.List;

import com.yigitucun.warden.organization.domain.Organization;
import org.jspecify.annotations.Nullable;

public record HomeRealmDiscoveryResult(
		Outcome outcome,
		String normalizedIdentifier,
		@Nullable String loginHint,
		@Nullable String matchedDomain,
		@Nullable Organization organization,
		List<DiscoveredIdentityProvider> ssoProviders,
		boolean localPasswordAllowed,
		boolean localPasskeyAllowed,
		boolean applyOrganizationContext
) {

	public enum Outcome {
		LOCAL_CREDENTIALS,
		ORGANIZATION_CHOOSER,
		DIRECT_SSO_REDIRECT
	}

	public HomeRealmDiscoveryResult {
		ssoProviders = ssoProviders == null ? List.of() : List.copyOf(ssoProviders);
	}

	public static HomeRealmDiscoveryResult localCredentials(
			String normalizedIdentifier,
			@Nullable String loginHint
	) {
		return new HomeRealmDiscoveryResult(
				Outcome.LOCAL_CREDENTIALS,
				normalizedIdentifier,
				loginHint,
				null,
				null,
				List.of(),
				true,
				true,
				false
		);
	}

	public static HomeRealmDiscoveryResult directSsoRedirect(
			String normalizedIdentifier,
			String loginHint,
			String matchedDomain,
			Organization organization,
			DiscoveredIdentityProvider provider,
			boolean applyOrganizationContext
	) {
		return new HomeRealmDiscoveryResult(
				Outcome.DIRECT_SSO_REDIRECT,
				normalizedIdentifier,
				loginHint,
				matchedDomain,
				organization,
				List.of(provider),
				false,
				false,
				applyOrganizationContext
		);
	}

	public static HomeRealmDiscoveryResult organizationChooser(
			String normalizedIdentifier,
			@Nullable String loginHint,
			@Nullable String matchedDomain,
			Organization organization,
			List<DiscoveredIdentityProvider> providers,
			boolean localPasswordAllowed,
			boolean localPasskeyAllowed,
			boolean applyOrganizationContext
	) {
		return new HomeRealmDiscoveryResult(
				Outcome.ORGANIZATION_CHOOSER,
				normalizedIdentifier,
				loginHint,
				matchedDomain,
				organization,
				providers,
				localPasswordAllowed,
				localPasskeyAllowed,
				applyOrganizationContext
		);
	}

	public @Nullable DiscoveredIdentityProvider singleRedirectProvider() {
		if (this.outcome != Outcome.DIRECT_SSO_REDIRECT || this.ssoProviders.size() != 1) {
			return null;
		}
		return this.ssoProviders.getFirst();
	}

	public @Nullable String internalBrokerLoginPath(String realmName) {
		DiscoveredIdentityProvider provider = singleRedirectProvider();
		if (provider == null || realmName == null || realmName.isBlank()) {
			return null;
		}
		return "/realms/" + realmName + "/broker/" + provider.alias() + "/login";
	}

}
