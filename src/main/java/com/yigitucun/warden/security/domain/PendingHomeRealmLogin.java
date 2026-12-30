package com.yigitucun.warden.security.domain;

import java.io.Serial;
import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import org.jspecify.annotations.Nullable;

/**
 * Session-scoped state for Identifier-First Login (Home Realm Discovery), preserving the
 * submitted identifier, optional OIDC {@code login_hint}, and Step 2 mode across PRG redirects,
 * credential validation failures, and upstream broker initiation.
 */
public record PendingHomeRealmLogin(
		UUID realmId,
		@Nullable String clientId,
		String identifier,
		@Nullable String loginHint,
		Step step,
		@Nullable UUID organizationId,
		boolean appliedOrganizationContext,
		@Nullable String forwardAuthRedirect,
		Instant createdAt
) implements Serializable {

	@Serial
	private static final long serialVersionUID = 1L;

	public static final String SESSION_ATTRIBUTE = "WARDEN_PENDING_HRD_LOGIN";
	public static final Duration MAX_AGE = Duration.ofMinutes(15);

	public enum Step implements Serializable {
		LOCAL_CREDENTIALS,
		ORGANIZATION_CHOOSER,
		DIRECT_SSO
	}

	public boolean matches(UUID expectedRealmId, @Nullable String expectedClientId) {
		if (expectedRealmId == null || !expectedRealmId.equals(this.realmId)) {
			return false;
		}
		if (this.clientId == null || this.clientId.isBlank()) {
			return expectedClientId == null || expectedClientId.isBlank();
		}
		return this.clientId.equals(expectedClientId);
	}

	public boolean isExpired(Instant now) {
		return this.createdAt == null || now.isAfter(this.createdAt.plus(MAX_AGE));
	}

}
