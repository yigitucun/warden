package com.yigitucun.warden.idp.application;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.client.application.ClientIdentityProviderPort;
import com.yigitucun.warden.client.application.ClientIdentityProviderSummary;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import org.springframework.stereotype.Component;

@Component
public class IdpClientIdentityProviderAdapter implements ClientIdentityProviderPort {

	private final IdentityProviderService identityProviderService;

	public IdpClientIdentityProviderAdapter(IdentityProviderService identityProviderService) {
		this.identityProviderService = identityProviderService;
	}

	@Override
	public List<ClientIdentityProviderSummary> findAllByRealm(UUID realmId) {
		return this.identityProviderService.findAllByRealm(realmId).stream()
				.map(IdpClientIdentityProviderAdapter::toSummary)
				.toList();
	}

	@Override
	public List<ClientIdentityProviderSummary> findEnabledByRealm(UUID realmId) {
		return this.identityProviderService.findEnabledByRealm(realmId).stream()
				.map(IdpClientIdentityProviderAdapter::toSummary)
				.toList();
	}

	public static ClientIdentityProviderSummary toSummary(IdentityProvider idp) {
		return new ClientIdentityProviderSummary(
				idp.id(),
				idp.alias(),
				idp.displayName(),
				idp.providerType().name(),
				idp.iconName(),
				idp.isOidc(),
				idp.enabled()
		);
	}

}
