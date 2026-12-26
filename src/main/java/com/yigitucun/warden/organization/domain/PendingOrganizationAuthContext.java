package com.yigitucun.warden.organization.domain;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.UUID;

public record PendingOrganizationAuthContext(
		UUID realmId,
		String clientId,
		UUID organizationId,
		String organizationPublicId,
		String organizationName,
		String organizationDisplayName,
		Instant selectedAt
) implements Serializable {

	@Serial
	private static final long serialVersionUID = 1L;

	public static final String SESSION_ATTRIBUTE = "WARDEN_PENDING_ORG_AUTH_CONTEXT";

	public boolean matches(UUID expectedRealmId, String expectedClientId) {
		if (expectedRealmId == null || !expectedRealmId.equals(this.realmId)) {
			return false;
		}
		if (this.clientId == null || this.clientId.isBlank()) {
			return expectedClientId == null || expectedClientId.isBlank();
		}
		return this.clientId.equals(expectedClientId);
	}

}
