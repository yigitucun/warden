package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.permission.application.PermissionSummary;
import com.yigitucun.warden.permission.domain.Permission;

public final class PermissionApiDtos {

	private PermissionApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record PermissionResponse(
			UUID id,
			String name,
			String description,
			long roleCount,
			Instant createdAt,
			Instant updatedAt
	) {

		public static PermissionResponse from(Permission permission, long roleCount) {
			return new PermissionResponse(
					permission.id(),
					permission.name(),
					permission.description(),
					roleCount,
					permission.createdAt(),
					permission.updatedAt()
			);
		}

		public static PermissionResponse from(PermissionSummary summary) {
			return from(summary.permission(), summary.roleCount());
		}

	}

	public record CreatePermissionRequest(
			String name,
			String description
	) {
	}

	public record UpdatePermissionRequest(
			String description
	) {
	}

	public record AssignPermissionsRequest(
			List<String> permissions
	) {
	}

}
