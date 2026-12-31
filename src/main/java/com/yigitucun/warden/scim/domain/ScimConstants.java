package com.yigitucun.warden.scim.domain;

public final class ScimConstants {

	public static final String SCIM_MEDIA_TYPE_VALUE = "application/scim+json";
	public static final String SCIM_MEDIA_TYPE_UTF8_VALUE = "application/scim+json;charset=UTF-8";

	public static final String SCHEMA_CORE_USER = "urn:ietf:params:scim:schemas:core:2.0:User";
	public static final String SCHEMA_CORE_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
	public static final String SCHEMA_LIST_RESPONSE = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
	public static final String SCHEMA_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error";
	public static final String SCHEMA_PATCH_OP = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
	public static final String SCHEMA_SERVICE_PROVIDER_CONFIG =
			"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
	public static final String SCHEMA_RESOURCE_TYPE = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
	public static final String SCHEMA_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema";

	public static final String TOKEN_PREFIX = "wscim_";

	public static final int DEFAULT_START_INDEX = 1;
	public static final int DEFAULT_COUNT = 50;
	public static final int MAX_COUNT = 200;

	private ScimConstants() {
	}

}
