package com.yigitucun.warden.delegatedadmin.application;

import java.time.Instant;
import java.util.UUID;

import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;

public record DelegatedRealmAdminView(
		UUID id,
		UUID userId,
		String username,
		String email,
		String firstName,
		String lastName,
		boolean userEnabled,
		UUID targetRealmId,
		String targetRealmSlug,
		DelegatedAdminAccessLevel accessLevel,
		UUID grantedByUserId,
		String grantedByUsername,
		Instant createdAt,
		Instant updatedAt
) {

	public String displayName() {
		String full = (((this.firstName != null) ? this.firstName : "")
				+ " " + ((this.lastName != null) ? this.lastName : "")).trim();
		return full.isEmpty() ? this.username : full;
	}

}
