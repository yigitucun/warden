package com.yigitucun.warden.scim.web;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimErrorType;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.http.MediaType;

public final class ScimDtos {

	public static final MediaType SCIM_MEDIA_TYPE = new MediaType("application", "scim+json", StandardCharsets.UTF_8);

	private ScimDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimErrorResponse(
			List<String> schemas,
			String status,
			@Nullable String scimType,
			String detail
	) {

		public static ScimErrorResponse of(int httpStatus, @Nullable ScimErrorType scimType, String detail) {
			return new ScimErrorResponse(
					List.of(ScimConstants.SCHEMA_ERROR),
					Integer.toString(httpStatus),
					scimType != null ? scimType.wireValue() : null,
					detail
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimListResponse<T>(
			List<String> schemas,
			long totalResults,
			int startIndex,
			int itemsPerPage,
			@JsonProperty("Resources") List<T> resources
	) {

		public static <T> ScimListResponse<T> of(List<T> resources, long totalResults, int startIndex) {
			List<T> safeResources = resources == null ? List.of() : List.copyOf(resources);
			return new ScimListResponse<>(
					List.of(ScimConstants.SCHEMA_LIST_RESPONSE),
					totalResults,
					startIndex,
					safeResources.size(),
					safeResources
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimMeta(
			String resourceType,
			@Nullable Instant created,
			@Nullable Instant lastModified,
			String location
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimName(
			@Nullable String formatted,
			@Nullable String givenName,
			@Nullable String familyName
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimEmail(
			String value,
			String type,
			boolean primary
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimUserGroup(
			String value,
			@JsonProperty("$ref") String ref,
			String display,
			String type
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimGroupMember(
			String value,
			@JsonProperty("$ref") String ref,
			@Nullable String display,
			String type
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimUserResource(
			List<String> schemas,
			String id,
			@Nullable String externalId,
			String userName,
			@Nullable ScimName name,
			String displayName,
			@Nullable List<ScimEmail> emails,
			boolean active,
			@Nullable List<ScimUserGroup> groups,
			ScimMeta meta
	) {

		public static ScimUserResource from(User user, String userLocation) {
			return from(user, userLocation, List.of());
		}

		public static ScimUserResource from(
				User user,
				String userLocation,
				@Nullable List<ScimUserGroup> groups
		) {
			String formattedName = buildFormattedName(user.firstName(), user.lastName());
			ScimName name = (user.firstName() != null || user.lastName() != null)
					? new ScimName(formattedName, user.firstName(), user.lastName())
					: null;
			String displayName = formattedName != null ? formattedName : user.username();
			List<ScimEmail> emails = (user.email() != null && !user.email().isBlank())
					? List.of(new ScimEmail(user.email(), "work", true))
					: null;
			ScimMeta meta = new ScimMeta("User", user.createdAt(), user.updatedAt(), userLocation);
			return new ScimUserResource(
					List.of(ScimConstants.SCHEMA_CORE_USER),
					user.id().toString(),
					user.scimExternalId(),
					user.username(),
					name,
					displayName,
					emails,
					user.enabled(),
					groups != null ? List.copyOf(groups) : null,
					meta
			);
		}

		private static @Nullable String buildFormattedName(@Nullable String firstName, @Nullable String lastName) {
			boolean hasFirst = firstName != null && !firstName.isBlank();
			boolean hasLast = lastName != null && !lastName.isBlank();
			if (hasFirst && hasLast) {
				return firstName.trim() + " " + lastName.trim();
			}
			if (hasFirst) {
				return firstName.trim();
			}
			if (hasLast) {
				return lastName.trim();
			}
			return null;
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ScimGroupResource(
			List<String> schemas,
			String id,
			@Nullable String externalId,
			String displayName,
			@Nullable List<ScimGroupMember> members,
			ScimMeta meta
	) {

		public static ScimGroupResource from(
				Group group,
				@Nullable List<ScimGroupMember> members,
				String groupLocation
		) {
			ScimMeta meta = new ScimMeta("Group", group.createdAt(), group.updatedAt(), groupLocation);
			return new ScimGroupResource(
					List.of(ScimConstants.SCHEMA_CORE_GROUP),
					group.id().toString(),
					group.scimExternalId(),
					group.name(),
					members != null ? List.copyOf(members) : null,
					meta
			);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record FeatureSupport(boolean supported) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record BulkSupport(boolean supported, int maxOperations, int maxPayloadSize) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record FilterSupport(boolean supported, int maxResults) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record AuthenticationScheme(
			String type,
			String name,
			String description,
			String specUri,
			boolean primary
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ServiceProviderConfigResponse(
			List<String> schemas,
			FeatureSupport patch,
			BulkSupport bulk,
			FilterSupport filter,
			FeatureSupport changePassword,
			FeatureSupport sort,
			FeatureSupport etag,
			List<AuthenticationScheme> authenticationSchemes,
			ScimMeta meta
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SchemaExtension(String schema, boolean required) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ResourceTypeResponse(
			List<String> schemas,
			String id,
			String name,
			String endpoint,
			String description,
			String schema,
			List<SchemaExtension> schemaExtensions,
			ScimMeta meta
	) {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SchemaAttribute(
			String name,
			String type,
			boolean multiValued,
			String description,
			boolean required,
			@Nullable Boolean caseExact,
			String mutability,
			String returned,
			String uniqueness,
			@Nullable List<SchemaAttribute> subAttributes,
			@Nullable List<String> referenceTypes,
			@Nullable List<String> canonicalValues
	) {

		public SchemaAttribute(
				String name,
				String type,
				boolean multiValued,
				String description,
				boolean required,
				@Nullable Boolean caseExact,
				String mutability,
				String returned,
				String uniqueness,
				@Nullable List<SchemaAttribute> subAttributes
		) {
			this(name, type, multiValued, description, required, caseExact, mutability, returned,
					uniqueness, subAttributes, null, null);
		}

	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SchemaResponse(
			List<String> schemas,
			String id,
			String name,
			String description,
			List<SchemaAttribute> attributes,
			ScimMeta meta
	) {
	}

}
