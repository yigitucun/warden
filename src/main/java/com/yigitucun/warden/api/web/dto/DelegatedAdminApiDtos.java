package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminView;

public final class DelegatedAdminApiDtos {

	private DelegatedAdminApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record DelegatedAdminResponse(
			UUID id,
			UUID userId,
			String username,
			String email,
			String targetRealmSlug,
			String accessLevel,
			UUID grantedByUserId,
			String grantedByUsername,
			Instant createdAt,
			Instant updatedAt
	) {

		public static DelegatedAdminResponse from(DelegatedRealmAdminView view) {
			return new DelegatedAdminResponse(
					view.id(),
					view.userId(),
					view.username(),
					view.email(),
					view.targetRealmSlug(),
					view.accessLevel().name(),
					view.grantedByUserId(),
					view.grantedByUsername(),
					view.createdAt(),
					view.updatedAt()
			);
		}

	}

	public record GrantDelegatedAdminRequest(
			UUID userId,
			String accessLevel
	) {
	}

	public record UpdateDelegatedAdminRequest(
			String accessLevel
	) {
	}

}
