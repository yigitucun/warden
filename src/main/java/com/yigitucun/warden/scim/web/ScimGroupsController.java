package com.yigitucun.warden.scim.web;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupInput;
import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupMemberView;
import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupPage;
import com.yigitucun.warden.scim.application.ScimGroupModels.ScimGroupView;
import com.yigitucun.warden.scim.application.ScimGroupPatchParser;
import com.yigitucun.warden.scim.application.ScimGroupPayloadParser;
import com.yigitucun.warden.scim.application.ScimGroupService;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimGroupPatchAction;
import com.yigitucun.warden.scim.domain.ScimPrincipal;
import com.yigitucun.warden.scim.web.ScimDtos.ScimGroupMember;
import com.yigitucun.warden.scim.web.ScimDtos.ScimGroupResource;
import com.yigitucun.warden.scim.web.ScimDtos.ScimListResponse;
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
		path = "/realms/{realm}/scim/v2/Groups",
		produces = { ScimConstants.SCIM_MEDIA_TYPE_VALUE, MediaType.APPLICATION_JSON_VALUE }
)
public class ScimGroupsController {

	private final ScimGroupService scimGroupService;
	private final RealmService realmService;
	private final WardenPublicUrl publicUrl;

	public ScimGroupsController(
			ScimGroupService scimGroupService,
			RealmService realmService,
			WardenPublicUrl publicUrl
	) {
		this.scimGroupService = scimGroupService;
		this.realmService = realmService;
		this.publicUrl = publicUrl;
	}

	@GetMapping
	public ResponseEntity<ScimListResponse<ScimGroupResource>> listGroups(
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
				excludedAttributes, ScimConstants.SCHEMA_CORE_GROUP);
		boolean excludeMembers = excluded.contains("members");

		ScimGroupPage page = this.scimGroupService.listGroups(
				principal, filter, startIndex, count, excludeMembers);
		String groupsBase = groupsBaseUrl(realm);
		String usersBase = usersBaseUrl(realm);
		Map<UUID, List<ScimGroupMemberView>> membersByGroupId = page.membersByGroupId();

		List<ScimGroupResource> resources = page.groups().stream()
				.map(group -> {
					List<ScimGroupMember> members = excludeMembers
							? null
							: toScimGroupMembers(
									membersByGroupId != null
											? membersByGroupId.getOrDefault(group.id(), List.of())
											: List.of(),
									usersBase
							);
					return ScimGroupResource.from(group, members, groupsBase + "/" + group.id());
				})
				.toList();
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimListResponse.of(resources, page.totalResults(), page.startIndex()));
	}

	@GetMapping("/{id}")
	public ResponseEntity<ScimGroupResource> getGroup(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") String groupId,
			@RequestParam(name = "excludedAttributes", required = false) List<String> excludedAttributes,
			Authentication authentication
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		Set<String> excluded = ScimWebSupport.parseExcludedAttributes(
				excludedAttributes, ScimConstants.SCHEMA_CORE_GROUP);
		boolean excludeMembers = excluded.contains("members");

		ScimGroupView view = this.scimGroupService.getGroup(principal, groupId, excludeMembers);
		List<ScimGroupMember> members = view.members() == null
				? null
				: toScimGroupMembers(view.members(), usersBaseUrl(realm));
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimGroupResource.from(view.group(), members, groupLocation(realm, view.group().id())));
	}

	@PostMapping(consumes = { ScimConstants.SCIM_MEDIA_TYPE_VALUE, MediaType.APPLICATION_JSON_VALUE })
	public ResponseEntity<ScimGroupResource> createGroup(
			@PathVariable("realm") String realmSlug,
			@RequestBody JsonNode body,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		ScimGroupInput input = ScimGroupPayloadParser.parse(body);
		ScimGroupView created = this.scimGroupService.createGroup(
				principal,
				input,
				request.getRemoteAddr(),
				request.getHeader(HttpHeaders.USER_AGENT)
		);
		String location = groupLocation(realm, created.group().id());
		List<ScimGroupMember> members = toScimGroupMembers(created.members(), usersBaseUrl(realm));
		return ResponseEntity.status(HttpStatus.CREATED)
				.location(URI.create(location))
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimGroupResource.from(created.group(), members, location));
	}

	@PutMapping(
			path = "/{id}",
			consumes = { ScimConstants.SCIM_MEDIA_TYPE_VALUE, MediaType.APPLICATION_JSON_VALUE }
	)
	public ResponseEntity<ScimGroupResource> replaceGroup(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") String groupId,
			@RequestBody JsonNode body,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		ScimGroupInput input = ScimGroupPayloadParser.parse(body);
		ScimGroupView updated = this.scimGroupService.replaceGroup(
				principal,
				groupId,
				input,
				request.getRemoteAddr(),
				request.getHeader(HttpHeaders.USER_AGENT)
		);
		List<ScimGroupMember> members = toScimGroupMembers(updated.members(), usersBaseUrl(realm));
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimGroupResource.from(updated.group(), members, groupLocation(realm, updated.group().id())));
	}

	@PatchMapping(
			path = "/{id}",
			consumes = { ScimConstants.SCIM_MEDIA_TYPE_VALUE, MediaType.APPLICATION_JSON_VALUE }
	)
	public ResponseEntity<ScimGroupResource> patchGroup(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") String groupId,
			@RequestBody JsonNode body,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		List<ScimGroupPatchAction> actions = ScimGroupPatchParser.parse(body);
		ScimGroupView updated = this.scimGroupService.patchGroup(
				principal,
				groupId,
				actions,
				request.getRemoteAddr(),
				request.getHeader(HttpHeaders.USER_AGENT)
		);
		List<ScimGroupMember> members = toScimGroupMembers(updated.members(), usersBaseUrl(realm));
		return ResponseEntity.ok()
				.contentType(ScimDtos.SCIM_MEDIA_TYPE)
				.body(ScimGroupResource.from(updated.group(), members, groupLocation(realm, updated.group().id())));
	}

	@DeleteMapping("/{id}")
	public ResponseEntity<Void> deleteGroup(
			@PathVariable("realm") String realmSlug,
			@PathVariable("id") String groupId,
			Authentication authentication,
			HttpServletRequest request
	) {
		resolveAuthorizedRealm(realmSlug, authentication);
		ScimPrincipal principal = ScimWebSupport.requirePrincipal(authentication);
		this.scimGroupService.deleteGroup(
				principal,
				groupId,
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

	private String groupsBaseUrl(Realm realm) {
		return this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/scim/v2/Groups";
	}

	private String usersBaseUrl(Realm realm) {
		return this.publicUrl.baseUrl() + "/realms/" + realm.name() + "/scim/v2/Users";
	}

	private String groupLocation(Realm realm, UUID groupId) {
		return groupsBaseUrl(realm) + "/" + groupId;
	}

	private static List<ScimGroupMember> toScimGroupMembers(
			@Nullable List<ScimGroupMemberView> memberViews,
			String usersBaseUrl
	) {
		if (memberViews == null || memberViews.isEmpty()) {
			return List.of();
		}
		return memberViews.stream()
				.map(m -> new ScimGroupMember(
						m.userId().toString(),
						usersBaseUrl + "/" + m.userId(),
						m.displayName(),
						"User"
				))
				.toList();
	}

}
