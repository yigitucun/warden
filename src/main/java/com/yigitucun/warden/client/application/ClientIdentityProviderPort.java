package com.yigitucun.warden.client.application;

import java.util.List;
import java.util.UUID;

/**
 * Outbound SPI port providing read-only realm identity provider summaries to the {@code client}
 * module without coupling {@code client} directly to {@code idp}.
 */
public interface ClientIdentityProviderPort {

	List<ClientIdentityProviderSummary> findAllByRealm(UUID realmId);

	List<ClientIdentityProviderSummary> findEnabledByRealm(UUID realmId);

}
