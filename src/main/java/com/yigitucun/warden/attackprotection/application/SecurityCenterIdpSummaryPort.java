package com.yigitucun.warden.attackprotection.application;

import java.util.List;
import java.util.UUID;

/**
 * Read-only outbound SPI port providing realm identity provider display labels to the Security Center
 * without coupling {@code attackprotection} to {@code idp}.
 */
public interface SecurityCenterIdpSummaryPort {

	List<IdentityProviderLabel> findAllByRealm(UUID realmId);

	record IdentityProviderLabel(String alias, String displayName) {
	}

}
