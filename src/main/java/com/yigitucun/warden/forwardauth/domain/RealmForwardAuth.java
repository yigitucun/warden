package com.yigitucun.warden.forwardauth.domain;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record RealmForwardAuth(
		UUID realmId,
		boolean enabled,
		List<String> allowedHosts,
		Instant updatedAt
) {

	public RealmForwardAuth {
		allowedHosts = allowedHosts == null ? List.of() : List.copyOf(allowedHosts);
	}

	public static RealmForwardAuth defaults(UUID realmId) {
		return new RealmForwardAuth(realmId, false, List.of(), null);
	}

	public String allowedHostsText() {
		return String.join("\n", this.allowedHosts);
	}

}
