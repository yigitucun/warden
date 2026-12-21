package com.yigitucun.warden.api.security;

/**
 * Fixed OAuth2 scopes governing access to the versioned M2M Admin REST API ({@code /api/v1/**}).
 *
 * <ul>
 *   <li>{@link #READ}: grants {@code GET} and {@code HEAD} access within the token's authorized realm scope.</li>
 *   <li>{@link #WRITE}: grants {@code POST}, {@code PUT}, {@code PATCH}, and {@code DELETE} access within the
 *       token's authorized realm scope. Does not implicitly grant read access.</li>
 * </ul>
 */
public final class AdminApiScopes {

	public static final String READ = "warden:admin:read";
	public static final String WRITE = "warden:admin:write";

	public static final String AUTHORITY_PREFIX = "SCOPE_";
	public static final String AUTHORITY_READ = AUTHORITY_PREFIX + READ;
	public static final String AUTHORITY_WRITE = AUTHORITY_PREFIX + WRITE;

	private AdminApiScopes() {
	}

}
