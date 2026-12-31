package com.yigitucun.warden.scim.web;

import java.util.List;
import java.util.Optional;

import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.web.ScimDtos.AuthenticationScheme;
import com.yigitucun.warden.scim.web.ScimDtos.BulkSupport;
import com.yigitucun.warden.scim.web.ScimDtos.FeatureSupport;
import com.yigitucun.warden.scim.web.ScimDtos.FilterSupport;
import com.yigitucun.warden.scim.web.ScimDtos.ResourceTypeResponse;
import com.yigitucun.warden.scim.web.ScimDtos.SchemaAttribute;
import com.yigitucun.warden.scim.web.ScimDtos.SchemaResponse;
import com.yigitucun.warden.scim.web.ScimDtos.ScimMeta;
import com.yigitucun.warden.scim.web.ScimDtos.ServiceProviderConfigResponse;
import org.springframework.stereotype.Service;

/**
 * Builds RFC 7643 SCIM 2.0 Discovery metadata documents ({@code ServiceProviderConfig},
 * {@code ResourceTypes}, and {@code Schemas}) scoped to a realm's SCIM base URL.
 */
@Service
public class ScimDiscoveryService {

	private static final List<SchemaAttribute> USER_ATTRIBUTES = List.of(
			new SchemaAttribute(
					"userName",
					"string",
					false,
					"Unique identifier for the User, typically used by the user to directly authenticate to the service provider.",
					true,
					false,
					"readWrite",
					"default",
					"server",
					null
			),
			new SchemaAttribute(
					"name",
					"complex",
					false,
					"The components of the user's real name.",
					false,
					null,
					"readWrite",
					"default",
					"none",
					List.of(
							new SchemaAttribute(
									"formatted",
									"string",
									false,
									"The full name, including all middle names, titles, and suffixes as appropriate, formatted for display.",
									false,
									false,
									"readWrite",
									"default",
									"none",
									null
							),
							new SchemaAttribute(
									"familyName",
									"string",
									false,
									"The family name of the User, or last name in most Western languages.",
									false,
									false,
									"readWrite",
									"default",
									"none",
									null
							),
							new SchemaAttribute(
									"givenName",
									"string",
									false,
									"The given name of the User, or first name in most Western languages.",
									false,
									false,
									"readWrite",
									"default",
									"none",
									null
							)
					)
			),
			new SchemaAttribute(
					"displayName",
					"string",
					false,
					"The name of the User, suitable for display to end-users.",
					false,
					false,
					"readWrite",
					"default",
					"none",
					null
			),
			new SchemaAttribute(
					"emails",
					"complex",
					true,
					"Email addresses for the user.",
					false,
					null,
					"readWrite",
					"default",
					"none",
					List.of(
							new SchemaAttribute(
									"value",
									"string",
									false,
									"Email address value for the user.",
									false,
									false,
									"readWrite",
									"default",
									"none",
									null
							),
							new SchemaAttribute(
									"type",
									"string",
									false,
									"A label indicating the attribute's function, e.g., 'work'.",
									false,
									false,
									"readWrite",
									"default",
									"none",
									null
							),
							new SchemaAttribute(
									"primary",
									"boolean",
									false,
									"A Boolean value indicating the 'primary' or preferred attribute value for this attribute.",
									false,
									null,
									"readWrite",
									"default",
									"none",
									null
							)
					)
			),
			new SchemaAttribute(
					"active",
					"boolean",
					false,
					"A Boolean value indicating the User's administrative status.",
					false,
					null,
					"readWrite",
					"default",
					"none",
					null
			),
			new SchemaAttribute(
					"groups",
					"complex",
					true,
					"A list of groups to which the user belongs, either through direct membership, through nested groups, or dynamically calculated.",
					false,
					null,
					"readOnly",
					"default",
					"none",
					List.of(
							new SchemaAttribute(
									"value",
									"string",
									false,
									"The identifier of the User's group.",
									false,
									false,
									"readOnly",
									"default",
									"none",
									null
							),
							new SchemaAttribute(
									"$ref",
									"reference",
									false,
									"The URI of the corresponding 'Group' resource to which the user belongs.",
									false,
									false,
									"readOnly",
									"default",
									"none",
									null,
									List.of("Group"),
									null
							),
							new SchemaAttribute(
									"display",
									"string",
									false,
									"A human-readable name, primarily used for display purposes.",
									false,
									false,
									"readOnly",
									"default",
									"none",
									null
							),
							new SchemaAttribute(
									"type",
									"string",
									false,
									"A label indicating the attribute's function, e.g., 'direct' or 'indirect'.",
									false,
									false,
									"readOnly",
									"default",
									"none",
									null,
									null,
									List.of("direct", "indirect")
							)
					)
			)
	);

	private static final List<SchemaAttribute> GROUP_ATTRIBUTES = List.of(
			new SchemaAttribute(
					"displayName",
					"string",
					false,
					"A human-readable name for the Group.",
					true,
					false,
					"readWrite",
					"default",
					"server",
					null
			),
			new SchemaAttribute(
					"members",
					"complex",
					true,
					"A list of members of the Group.",
					false,
					null,
					"readWrite",
					"default",
					"none",
					List.of(
							new SchemaAttribute(
									"value",
									"string",
									false,
									"Identifier of the member of this Group.",
									false,
									false,
									"immutable",
									"default",
									"none",
									null
							),
							new SchemaAttribute(
									"$ref",
									"reference",
									false,
									"The URI corresponding to a SCIM resource that is a member of this Group.",
									false,
									false,
									"immutable",
									"default",
									"none",
									null,
									List.of("User"),
									null
							),
							new SchemaAttribute(
									"display",
									"string",
									false,
									"A human-readable name for the Group member.",
									false,
									false,
									"readOnly",
									"default",
									"none",
									null
							),
							new SchemaAttribute(
									"type",
									"string",
									false,
									"A label indicating the type of resource, e.g., 'User'.",
									false,
									false,
									"immutable",
									"default",
									"none",
									null,
									null,
									List.of("User")
							)
					)
			)
	);

	public ServiceProviderConfigResponse getServiceProviderConfig(String scimBaseUrl) {
		return new ServiceProviderConfigResponse(
				List.of(ScimConstants.SCHEMA_SERVICE_PROVIDER_CONFIG),
				new FeatureSupport(true),
				new BulkSupport(false, 0, 0),
				new FilterSupport(true, ScimConstants.MAX_COUNT),
				new FeatureSupport(false),
				new FeatureSupport(false),
				new FeatureSupport(false),
				List.of(new AuthenticationScheme(
						"oauthbearertoken",
						"OAuth Bearer Token",
						"Authentication scheme using the OAuth Bearer Token Standard",
						"https://www.rfc-editor.org/info/rfc6750",
						true
				)),
				new ScimMeta("ServiceProviderConfig", null, null, scimBaseUrl + "/ServiceProviderConfig")
		);
	}

	public List<ResourceTypeResponse> getResourceTypes(String scimBaseUrl) {
		return List.of(buildUserResourceType(scimBaseUrl), buildGroupResourceType(scimBaseUrl));
	}

	public Optional<ResourceTypeResponse> findResourceType(String scimBaseUrl, String id) {
		if (id == null || id.isBlank()) {
			return Optional.empty();
		}
		return getResourceTypes(scimBaseUrl).stream()
				.filter(rt -> rt.id().equalsIgnoreCase(id.trim()))
				.findFirst();
	}

	public List<SchemaResponse> getSchemas(String scimBaseUrl) {
		return List.of(buildUserSchema(scimBaseUrl), buildGroupSchema(scimBaseUrl));
	}

	public Optional<SchemaResponse> findSchema(String scimBaseUrl, String id) {
		if (id == null || id.isBlank()) {
			return Optional.empty();
		}
		return getSchemas(scimBaseUrl).stream()
				.filter(schema -> schema.id().equals(id.trim()))
				.findFirst();
	}

	private static ResourceTypeResponse buildUserResourceType(String scimBaseUrl) {
		return new ResourceTypeResponse(
				List.of(ScimConstants.SCHEMA_RESOURCE_TYPE),
				"User",
				"User",
				"/Users",
				"User Account",
				ScimConstants.SCHEMA_CORE_USER,
				List.of(),
				new ScimMeta("ResourceType", null, null, scimBaseUrl + "/ResourceTypes/User")
		);
	}

	private static ResourceTypeResponse buildGroupResourceType(String scimBaseUrl) {
		return new ResourceTypeResponse(
				List.of(ScimConstants.SCHEMA_RESOURCE_TYPE),
				"Group",
				"Group",
				"/Groups",
				"Group",
				ScimConstants.SCHEMA_CORE_GROUP,
				List.of(),
				new ScimMeta("ResourceType", null, null, scimBaseUrl + "/ResourceTypes/Group")
		);
	}

	private static SchemaResponse buildUserSchema(String scimBaseUrl) {
		return new SchemaResponse(
				List.of(ScimConstants.SCHEMA_SCHEMA),
				ScimConstants.SCHEMA_CORE_USER,
				"User",
				"User Account",
				USER_ATTRIBUTES,
				new ScimMeta("Schema", null, null, scimBaseUrl + "/Schemas/" + ScimConstants.SCHEMA_CORE_USER)
		);
	}

	private static SchemaResponse buildGroupSchema(String scimBaseUrl) {
		return new SchemaResponse(
				List.of(ScimConstants.SCHEMA_SCHEMA),
				ScimConstants.SCHEMA_CORE_GROUP,
				"Group",
				"Group",
				GROUP_ATTRIBUTES,
				new ScimMeta("Schema", null, null, scimBaseUrl + "/Schemas/" + ScimConstants.SCHEMA_CORE_GROUP)
		);
	}

}
