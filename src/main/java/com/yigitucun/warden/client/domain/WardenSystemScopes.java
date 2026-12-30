package com.yigitucun.warden.client.domain;

import java.util.Set;

import org.jspecify.annotations.Nullable;

/**
 * Reserved Warden system OAuth2 scopes and audiences shared between OAuth2 token issuance,
 * resource-server validation, and the Admin REST API.
 */
public final class WardenSystemScopes {

	public static final String RESERVED_SCOPE_PREFIX = "warden:";
	public static final String ADMIN_API_AUDIENCE = "warden:admin-api";

	public static final String ADMIN_API_READ = "warden:admin:read";
	public static final String ADMIN_API_WRITE = "warden:admin:write";

	private WardenSystemScopes() {
	}

	public static boolean containsAdminApiScope(@Nullable Set<String> scopes) {
		if (scopes == null || scopes.isEmpty()) {
			return false;
		}
		return scopes.contains(ADMIN_API_READ) || scopes.contains(ADMIN_API_WRITE);
	}

}
