package com.yigitucun.warden.delegatedadmin.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

@Table("delegated_realm_admins")
public record DelegatedRealmAdmin(
		@Id UUID id,
		UUID userId,
		UUID targetRealmId,
		DelegatedAdminAccessLevel accessLevel,
		UUID grantedByUserId,
		Instant createdAt,
		Instant updatedAt
) {

	public static DelegatedRealmAdmin create(
			UUID userId,
			UUID targetRealmId,
			DelegatedAdminAccessLevel accessLevel,
			UUID grantedByUserId,
			Instant now
	) {
		return new DelegatedRealmAdmin(null, userId, targetRealmId, accessLevel, grantedByUserId, now, now);
	}

	public DelegatedRealmAdmin withAccessLevel(DelegatedAdminAccessLevel newAccessLevel, Instant now) {
		return new DelegatedRealmAdmin(
				this.id,
				this.userId,
				this.targetRealmId,
				newAccessLevel,
				this.grantedByUserId,
				this.createdAt,
				now
		);
	}
}
