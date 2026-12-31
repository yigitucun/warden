package com.yigitucun.warden.scim.web;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.application.ScimPatchParser;
import com.yigitucun.warden.scim.application.ScimUserModels.ScimUserGroupView;
import com.yigitucun.warden.scim.application.ScimUserModels.ScimUserInput;
import com.yigitucun.warden.scim.application.ScimUserModels.ScimUserPage;
import com.yigitucun.warden.scim.application.ScimUserModels.ScimUserView;
import com.yigitucun.warden.scim.application.ScimUserPayloadParser;
import com.yigitucun.warden.scim.application.ScimUserService;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimPrincipal;
import com.yigitucun.warden.scim.domain.ScimUserPatchAction;
import com.yigitucun.warden.scim.web.ScimDtos.ScimListResponse;
import com.yigitucun.warden.scim.web.ScimDtos.ScimUserGroup;
import com.yigitucun.warden.scim.web.ScimDtos.ScimUserResource;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

@RestController
@RequestMapping(
		path = "/realms/{realm}/scim/v2/Users",
		produces = { ScimConstants.SCIM_MEDIA_TYPE_VALUE, MediaType.APPLICATION_JSON_VALUE }
)
public class ScimUsersController {

	private final ScimUserService scimUserService;
	private final RealmService realmService;
	private final WardenPublicUrl publicUrl;

	public ScimUsersController(
			ScimUserService scimUserService,
			RealmService realmService,
			WardenPublicUrl publicUrl
	) {
		this.scimUserService = scimUserService;
		this.realmService = realmService;
		this.publicUrl = publicUrl;
	}

	@GetMapping
	public ResponseEntity<ScimListResponse<ScimUserResource>> listUsers(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "filter", required = false) String filter,
			@RequestParam(name = "startIndex", required = false) Integer startIndex,
			@RequestParam(name = "count", required = false) Integer count,
			@RequestParam(name = "excludedAttributes", required = false) List<String> excludedAttributes,
			Authentication authentication
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		Set<String> excluded = ScimWebSupport.parseExcludedAttributes(
				excludedAttributes, ScimConstants.SCHEMA_CORE_USER);
		boolean excludeGroups = excluded.contains("groups");

		ScimUserPage page = this.scimUserService.listUsers(principal, filter, startIndex, count, excludeGroups);
		String usersBase = usersBaseUrl(realm);
		String groupsBase = groupsBaseUrl(realm);
		Map<UUID, List<ScimUserGroupView>> groupsByUserId = page.groupsByUserId();

		List<ScimUserResource> resources = page.users().stream()
				.map(user -> {
					List<ScimUserGroup> groups = excludeGroups
							? null
							: toScimUserGroups(
									groupsByUserId != null ? groupsByUserId.getOrDefault(user.id(), List.of()) : List.of(),
									groupsBase
							);
					return ScimUserResource.from(user, usersBase + "/" + user.id(), groups);
				})
				.toList();
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimListResponse.of(resources, page.totalResults(), page.startIndex()));
	}

	@GetMapping("/{id}")
	public ResponseEntity<ScimUserResource> getUser(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") String userId,
			@RequestParam(name = "excludedAttributes", required = false) List<String> excludedAttributes,
			Authentication authentication
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		Set<String> excluded = ScimWebSupport.parseExcludedAttributes(
				excludedAttributes, ScimConstants.SCHEMA_CORE_USER);
		boolean excludeGroups = excluded.contains("groups");

		ScimUserView view = this.scimUserService.getUserView(principal, userId, excludeGroups);
		List<ScimUserGroup> groups = view.groups() == null
				? null
				: toScimUserGroups(view.groups(), groupsBaseUrl(realm));
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimUserResource.from(view.user(), userLocation(realm, view.user()), groups));
	}

	@PostMapping(consumes = { ScimConstants.SCIM_MEDIA_TYPE_VALUE, MediaType.APPLICATION_JSON_VALUE })
	public ResponseEntity<ScimUserResource> createUser(
			@PathVariable("realm") String realmSlug,
			@RequestBody JsonNode body,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		ScimUserInput input = ScimUserPayloadParser.parse(body);
		User created = this.scimUserService.createUser(
				principal,
				input,
				request.getRemoteAddr(),
				request.getHeader(HttpHeaders.USER_AGENT)
		);
		String location = userLocation(realm, created);
		return ResponseEntity.status(HttpStatus.CREATED)
				.location(URI.create(location))
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimUserResource.from(created, location, List.of()));
	}

	@PutMapping(
			path = "/{id}",
			consumes = { ScimConstants.SCIM_MEDIA_TYPE_VALUE, MediaType.APPLICATION_JSON_VALUE }
	)
	public ResponseEntity<ScimUserResource> replaceUser(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") String userId,
			@RequestBody JsonNode body,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		ScimUserInput input = ScimUserPayloadParser.parse(body);
		User updated = this.scimUserService.replaceUser(
				principal,
				userId,
				input,
				request.getRemoteAddr(),
				request.getHeader(HttpHeaders.USER_AGENT)
		);
		List<ScimUserGroup> groups = toScimUserGroups(
				this.scimUserService.findUserGroups(principal, updated.id()),
				groupsBaseUrl(realm)
		);
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimUserResource.from(updated, userLocation(realm, updated), groups));
	}

	@PatchMapping(
			path = "/{id}",
			consumes = { ScimConstants.SCIM_MEDIA_TYPE_VALUE, MediaType.APPLICATION_JSON_VALUE }
	)
	public ResponseEntity<ScimUserResource> patchUser(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") String userId,
			@RequestBody JsonNode body,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		List<ScimUserPatchAction> actions = ScimPatchParser.parse(body);
		User updated = this.scimUserService.patchUser(
				principal,
				userId,
				actions,
				request.getRemoteAddr(),
				request.getHeader(HttpHeaders.USER_AGENT)
		);
		List<ScimUserGroup> groups = toScimUserGroups(
				this.scimUserService.findUserGroups(principal, updated.id()),
				groupsBaseUrl(realm)
		);
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimUserResource.from(updated, userLocation(realm, updated), groups));
	}

	@DeleteMapping("/{id}")
	public ResponseEntity<Void> deleteUser(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") String userId,
			Authentication authentication,
			HttpServletRequest request
	) {
		resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		this.scimUserService.deleteUser(
				principal,
				userId,
				request.getRemoteAddr(),
				request.getHeader(HttpHeaders.USER_AGENT)
		);
		return ResponseEntity.noContent().build();
	}

	private Realm resolveAuthorizedRealm(String realmSlug, Authentication authentication) {
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		Realm realm = this.realmService.getByName(realmSlug);
		if (!realm.id().equals(principal.realmId())) {
			throw ScimException.unauthorized("SCIM bearer token is not valid for this realm.");
		}
		return realm;
	}

	private String usersBaseUrl(Realm realm) {
		return this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/scim/v2/Users";
	}

	private String groupsBaseUrl(Realm realm) {
		return this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/scim/v2/Groups";
	}

	private String userLocation(Realm realm, User user) {
		return usersBaseUrl(realm) + "/" + user.id();
	}

	private static List<ScimUserGroup> toScimUserGroups(
			@Nullable List<ScimUserGroupView> groupViews,
			String groupsBaseUrl
	) {
		if (groupViews == null || groupViews.isEmpty()) {
			return List.of();
		}
		return groupViews.stream()
				.map(g -> new ScimUserGroup(
						g.groupId().toString(),
						groupsBaseUrl + "/" + g.groupId(),
						g.displayName(),
						"direct"
				))
				.toList();
	}

}
