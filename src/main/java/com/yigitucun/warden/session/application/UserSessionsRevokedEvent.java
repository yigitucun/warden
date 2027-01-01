package com.yigitucun.warden.session.application;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

import org.jspecify.annotations.Nullable;

/**
 * Synchronous domain event published inside the session-revocation transaction whenever one or
 * more user sessions are revoked.
 */
public record UserSessionsRevokedEvent(
		UUID realmId,
		UUID userId,
		@Nullable String username,
		Scope scope,
		List<String> oidcSids
) {

	public enum Scope {
		SINGLE_SESSION,
		MULTIPLE_SESSIONS,
		ALL_USER_SESSIONS
	}

	public UserSessionsRevokedEvent {
		Objects.requireNonNull(realmId, "realmId must not be null");
		Objects.requireNonNull(userId, "userId must not be null");
		Objects.requireNonNull(scope, "scope must not be null");
		oidcSids = oidcSids == null ? List.of() : List.copyOf(oidcSids);
	}

}
