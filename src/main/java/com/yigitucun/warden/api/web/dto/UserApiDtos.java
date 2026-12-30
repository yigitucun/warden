package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.user.application.UserMetadataValidator;
import com.yigitucun.warden.user.application.UserPage;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.userimport.application.BulkImportConflictMode;
import com.yigitucun.warden.userimport.application.BulkUserImportError;
import com.yigitucun.warden.userimport.application.BulkUserImportResult;

public final class UserApiDtos {

	private UserApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record UserSummaryResponse(
			UUID id,
			String username,
			String email,
			String firstName,
			String lastName,
			boolean enabled,
			boolean emailVerified,
			boolean locked,
			Instant lockedUntil,
			Instant createdAt,
			Instant updatedAt
	) {

		public static UserSummaryResponse from(User user) {
			return new UserSummaryResponse(
					user.id(),
					user.username(),
					user.email(),
					user.firstName(),
					user.lastName(),
					user.enabled(),
					user.emailVerified(),
					user.isLocked(),
					user.lockedUntil(),
					user.createdAt(),
					user.updatedAt()
			);
		}

	}

	public record UserPageResponse(
			List<UserSummaryResponse> items,
			int page,
			int pageSize,
			long totalItems,
			int totalPages
	) {

		public UserPageResponse {
			items = items == null ? List.of() : List.copyOf(items);
		}

		public static UserPageResponse from(UserPage page) {
			return new UserPageResponse(
					page.items().stream().map(UserSummaryResponse::from).toList(),
					page.page(),
					page.pageSize(),
					page.totalItems(),
					page.totalPages()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record UserResponse(
			UUID id,
			String username,
			String email,
			String firstName,
			String lastName,
			boolean enabled,
			boolean emailVerified,
			boolean locked,
			Instant lockedUntil,
			boolean hasPassword,
			boolean mfaEnabled,
			List<String> roles,
			List<String> groups,
			List<String> effectiveRoles,
			List<String> effectivePermissions,
			Map<String, Object> publicMetadata,
			Map<String, Object> privateMetadata,
			Instant createdAt,
			Instant updatedAt
	) {

		public UserResponse {
			roles = roles == null ? List.of() : List.copyOf(roles);
			groups = groups == null ? List.of() : List.copyOf(groups);
			effectiveRoles = effectiveRoles == null ? List.of() : List.copyOf(effectiveRoles);
			effectivePermissions = effectivePermissions == null ? List.of() : List.copyOf(effectivePermissions);
			publicMetadata = publicMetadata == null ? Map.of() : publicMetadata;
			privateMetadata = privateMetadata == null ? Map.of() : privateMetadata;
		}

		public static UserResponse from(
				User user,
				boolean hasPassword,
				boolean mfaEnabled,
				List<String> roles,
				List<String> groups,
				List<String> effectiveRoles
		) {
			return from(user, hasPassword, mfaEnabled, roles, groups, effectiveRoles, List.of());
		}

		public static UserResponse from(
				User user,
				boolean hasPassword,
				boolean mfaEnabled,
				List<String> roles,
				List<String> groups,
				List<String> effectiveRoles,
				List<String> effectivePermissions
		) {
			return new UserResponse(
					user.id(),
					user.username(),
					user.email(),
					user.firstName(),
					user.lastName(),
					user.enabled(),
					user.emailVerified(),
					user.isLocked(),
					user.lockedUntil(),
					hasPassword,
					mfaEnabled,
					roles,
					groups,
					effectiveRoles,
					effectivePermissions,
					UserMetadataValidator.parseObject(user.publicMetadata()),
					UserMetadataValidator.parseObject(user.privateMetadata()),
					user.createdAt(),
					user.updatedAt()
			);
		}

	}

	public record CreateUserRequest(
			String username,
			String email,
			String firstName,
			String lastName,
			String password,
			Boolean enabled,
			Boolean emailVerified,
			Map<String, Object> publicMetadata,
			Map<String, Object> privateMetadata
	) {

		public CreateUserRequest(
				String username,
				String email,
				String firstName,
				String lastName,
				String password,
				Boolean enabled,
				Boolean emailVerified
		) {
			this(username, email, firstName, lastName, password, enabled, emailVerified, null, null);
		}

	}

	public record PatchUserRequest(
			String email,
			String firstName,
			String lastName,
			Boolean enabled,
			Boolean emailVerified,
			Map<String, Object> publicMetadata,
			Map<String, Object> privateMetadata
	) {

		public PatchUserRequest(
				String email,
				String firstName,
				String lastName,
				Boolean enabled,
				Boolean emailVerified
		) {
			this(email, firstName, lastName, enabled, emailVerified, null, null);
		}

	}

	public record ResetPasswordRequest(
			String password
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record LinkedIdentityResponse(
			UUID id,
			UUID providerId,
			String providerAlias,
			String providerDisplayName,
			String providerType,
			String externalUserId,
			String externalEmail,
			String externalUsername,
			Instant createdAt,
			Instant lastUsedAt
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record BulkUserImportErrorResponse(
			int rowNumber,
			String identifier,
			String field,
			String message
	) {

		public static BulkUserImportErrorResponse from(BulkUserImportError error) {
			return new BulkUserImportErrorResponse(
					error.rowNumber(),
					error.identifier(),
					error.field(),
					error.message()
			);
		}

	}

	public record BulkUserImportResponse(
			boolean dryRun,
			BulkImportConflictMode conflictMode,
			int total,
			int created,
			int updated,
			int skipped,
			int failed,
			List<BulkUserImportErrorResponse> errors
	) {

		public BulkUserImportResponse {
			errors = errors == null ? List.of() : List.copyOf(errors);
		}

		public static BulkUserImportResponse from(BulkUserImportResult result) {
			return new BulkUserImportResponse(
					result.dryRun(),
					result.conflictMode(),
					result.total(),
					result.created(),
					result.updated(),
					result.skipped(),
					result.failed(),
					result.errors().stream().map(BulkUserImportErrorResponse::from).toList()
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record UserSessionResponse(
			UUID id,
			UUID userId,
			String ipAddress,
			String userAgent,
			Instant createdAt,
			Instant lastAccessedAt,
			Instant revokedAt
	) {

		public static UserSessionResponse from(UserSession session) {
			return new UserSessionResponse(
					session.id(),
					session.userId(),
					session.ipAddress(),
					session.userAgent(),
					session.createdAt(),
					session.lastAccessedAt(),
					session.revokedAt()
			);
		}

	}

}
