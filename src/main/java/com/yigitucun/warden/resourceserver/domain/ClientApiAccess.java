package com.yigitucun.warden.resourceserver.domain;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("oauth2_client_api_access")
public record ClientApiAccess(
		@Id UUID id,
		UUID realmId,
		UUID registeredClientId,
		UUID resourceServerId,
		ApiAccessChannel accessChannel,
		boolean enabled,
		List<String> allowedScopes,
		Instant updatedAt
) {

	@PersistenceCreator
	public ClientApiAccess {
		allowedScopes = allowedScopes == null ? List.of() : List.copyOf(allowedScopes);
	}

	public static ClientApiAccess create(
			UUID realmId,
			UUID registeredClientId,
			UUID resourceServerId,
			ApiAccessChannel accessChannel,
			boolean enabled,
			List<String> allowedScopes,
			Instant now
	) {
		return new ClientApiAccess(
				null,
				realmId,
				registeredClientId,
				resourceServerId,
				accessChannel,
				enabled,
				allowedScopes,
				now
		);
	}

	public ClientApiAccess withGrant(boolean enabled, List<String> allowedScopes, Instant now) {
		return new ClientApiAccess(
				this.id,
				this.realmId,
				this.registeredClientId,
				this.resourceServerId,
				this.accessChannel,
				enabled,
				allowedScopes,
				now
		);
	}

}
