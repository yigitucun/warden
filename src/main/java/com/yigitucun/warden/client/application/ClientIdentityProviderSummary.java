package com.yigitucun.warden.client.application;

import java.util.UUID;

/**
 * Minimal read-only identity provider summary owned by the {@code client} module to keep
 * client connection views and policies decoupled from {@code idp}.
 */
public record ClientIdentityProviderSummary(
		UUID id,
		String alias,
		String displayName,
		String providerType,
		String iconName,
		boolean oidc,
		boolean enabled
) {
}
