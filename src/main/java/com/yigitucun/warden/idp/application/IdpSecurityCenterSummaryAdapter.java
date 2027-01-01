package com.yigitucun.warden.idp.application;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.SecurityCenterIdpSummaryPort;
import org.springframework.stereotype.Component;

@Component
public class IdpSecurityCenterSummaryAdapter implements SecurityCenterIdpSummaryPort {

	private final IdentityProviderService identityProviderService;

	public IdpSecurityCenterSummaryAdapter(IdentityProviderService identityProviderService) {
		this.identityProviderService = identityProviderService;
	}

	@Override
	public List<IdentityProviderLabel> findAllByRealm(UUID realmId) {
		return this.identityProviderService.findAllByRealm(realmId).stream()
				.map(idp -> new IdentityProviderLabel(idp.alias(), idp.displayName()))
				.toList();
	}

}
