package com.yigitucun.warden.organization.application;

import java.util.UUID;

/**
 * Lightweight, cross-module projection of an enabled identity provider resolved
 * during Home Realm Discovery. Keeps downstream authentication controllers decoupled
 * from {@code idp} internal domain classes.
 */
public record DiscoveredIdentityProvider(
		UUID id,
		String alias,
		String displayName,
		String iconName,
		boolean oidc
) {
}
