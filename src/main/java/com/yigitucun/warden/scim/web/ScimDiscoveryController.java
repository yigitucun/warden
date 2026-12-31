package com.yigitucun.warden.scim.web;

import java.util.List;

import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimPrincipal;
import com.yigitucun.warden.scim.web.ScimDtos.ResourceTypeResponse;
import com.yigitucun.warden.scim.web.ScimDtos.SchemaResponse;
import com.yigitucun.warden.scim.web.ScimDtos.ScimListResponse;
import com.yigitucun.warden.scim.web.ScimDtos.ServiceProviderConfigResponse;
import com.yigitucun.warden.web.WardenPublicUrl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(
		path = "/realms/{realm}/scim/v2",
		produces = { ScimConstants.SCIM_MEDIA_TYPE_VALUE, MediaType.APPLICATION_JSON_VALUE }
)
public class ScimDiscoveryController {

	private final ScimDiscoveryService discoveryService;
	private final RealmService realmService;
	private final WardenPublicUrl publicUrl;

	public ScimDiscoveryController(
			ScimDiscoveryService discoveryService,
			RealmService realmService,
			WardenPublicUrl publicUrl
	) {
		this.discoveryService = discoveryService;
		this.realmService = realmService;
		this.publicUrl = publicUrl;
	}

	@GetMapping("/ServiceProviderConfig")
	public ResponseEntity<ServiceProviderConfigResponse> serviceProviderConfig(
			@PathVariable("realm") String realmSlug,
			Authentication authentication
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ServiceProviderConfigResponse body = this.discoveryService.getServiceProviderConfig(scimBaseUrl(realm));
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(body);
	}

	@GetMapping("/ResourceTypes")
	public ResponseEntity<ScimListResponse<ResourceTypeResponse>> resourceTypes(
			@PathVariable("realm") String realmSlug,
			Authentication authentication
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		List<ResourceTypeResponse> types = this.discoveryService.getResourceTypes(scimBaseUrl(realm));
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimListResponse.of(types, types.size(), 1));
	}

	@GetMapping("/ResourceTypes/{id}")
	public ResponseEntity<ResourceTypeResponse> resourceType(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") String id,
			Authentication authentication
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ResourceTypeResponse type = this.discoveryService.findResourceType(scimBaseUrl(realm), id)
				.orElseThrow(() -> ScimException.notFound("ResourceType not found: " + id));
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(type);
	}

	@GetMapping("/Schemas")
	public ResponseEntity<ScimListResponse<SchemaResponse>> schemas(
			@PathVariable("realm") String realmSlug,
			Authentication authentication
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		List<SchemaResponse> schemas = this.discoveryService.getSchemas(scimBaseUrl(realm));
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimListResponse.of(schemas, schemas.size(), 1));
	}

	@GetMapping("/Schemas/{id}")
	public ResponseEntity<SchemaResponse> schema(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") String id,
			Authentication authentication
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		SchemaResponse schema = this.discoveryService.findSchema(scimBaseUrl(realm), id)
				.orElseThrow(() -> ScimException.notFound("Schema not found: " + id));
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(schema);
	}

	private Realm resolveAuthorizedRealm(String realmSlug, Authentication authentication) {
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		Realm realm = this.realmService.getByName(realmSlug);
		if (!realm.id().equals(principal.realmId())) {
			throw ScimException.unauthorized("SCIM bearer token is not valid for this realm.");
		}
		return realm;
	}

	private String scimBaseUrl(Realm realm) {
		return this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/scim/v2";
	}

}
