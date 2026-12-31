package com.yigitucun.warden.role.application;

import java.util.Collection;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Domain event published when the {@code ADMIN} role in the {@code master} realm is removed
 * from one or more users, either directly or indirectly via group membership, group role
 * unassignment, or deletion of a group holding the {@code ADMIN} role.
 */
public record MasterAdminRoleRevokedEvent(UUID realmId, Set<UUID> userIds) {

	public MasterAdminRoleRevokedEvent {
		Objects.requireNonNull(realmId, "realmId must not be null");
		userIds = userIds == null ? Set.of() : Set.copyOf(userIds);
	}

	public MasterAdminRoleRevokedEvent(UUID realmId, Collection<UUID> userIds) {
		this(realmId, userIds == null ? Set.of() : Set.copyOf(userIds));
	}

}
