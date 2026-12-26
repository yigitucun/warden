package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.AddOrganizationApplicationRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.AddOrganizationConnectionRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.AddOrganizationMemberRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.AnyOrgM2mClientResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.CreateOrganizationRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.CreateOrganizationRoleRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.LinkOrganizationGroupRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationApplicationsResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationConnectionResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationConnectionsResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationDetailResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationGroupResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationM2mClientResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationM2mResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationMemberPageResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationMemberResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationPageResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.OrganizationRoleResponse;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.PatchOrganizationConnectionRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.PatchOrganizationRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.PatchOrganizationRoleRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.PutAnyOrgM2mRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.PutApplicationPolicyRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.PutMetadataEntryRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.PutOrganizationBrandingRequest;
import com.yigitucun.warden.api.web.dto.OrganizationApiDtos.PutOrganizationRoleIdsRequest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationApplicationsView;
import com.yigitucun.warden.organization.application.OrganizationGroupView;
import com.yigitucun.warden.organization.application.OrganizationM2mView;
import com.yigitucun.warden.organization.application.OrganizationM2mView.OrganizationM2mClientItem;
import com.yigitucun.warden.organization.application.OrganizationMemberPage;
import com.yigitucun.warden.organization.application.OrganizationMemberView;
import com.yigitucun.warden.organization.application.OrganizationNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationPage;
import com.yigitucun.warden.organization.application.OrganizationRoleSummary;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserNotFoundException;
import jakarta.servlet.http.HttpServletRequest;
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
import org.springframework.web.util.UriUtils;

import static java.nio.charset.StandardCharsets.UTF_8;

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/organizations", produces = MediaType.APPLICATION_JSON_VALUE)
public class OrganizationApiController {

	private final RealmService realmService;
	private final OrganizationService organizationService;
	private final OAuth2ClientService clientService;
	private final AdminApiAuditHelper auditHelper;

	public OrganizationApiController(
			RealmService realmService,
			OrganizationService organizationService,
			OAuth2ClientService clientService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.organizationService = organizationService;
		this.clientService = clientService;
		this.auditHelper = auditHelper;
	}

	// --- Organizations CRUD ---

	@GetMapping
	public OrganizationPageResponse list(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "q", required = false) String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		OrganizationPage orgPage = this.organizationService.findSummariesPage(realm.id(), query, page, size);
		return OrganizationPageResponse.from(orgPage);
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<OrganizationResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateOrganizationRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization created = this.organizationService.create(realm.id(), body.name(), body.displayName());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_CREATED,
				"ORGANIZATION",
				created.id().toString(),
				request,
				created.publicId() + " (" + created.name() + ")"
		);
		URI location = URI.create("/api/v1/realms/" + UriUtils.encodePathSegment(realm.name(), UTF_8)
				+ "/organizations/" + UriUtils.encodePathSegment(created.publicId(), UTF_8));
		return ResponseEntity.created(location).body(OrganizationResponse.from(created));
	}

	// --- Tenant-level Any-Org M2M (literal path placed before /{orgId}) ---

	@GetMapping("/m2m-any")
	public List<AnyOrgM2mClientResponse> listAnyOrgM2m(@PathVariable("realm") String realmSlug) {
		Realm realm = this.realmService.getByName(realmSlug);
		return this.organizationService.findM2mClientsByRealm(realm.id()).stream()
				.map(AnyOrgM2mClientResponse::from)
				.toList();
	}

	@PutMapping(path = "/m2m-any/{clientId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public AnyOrgM2mClientResponse updateAnyOrgM2m(
			@PathVariable("realm") String realmSlug,
			@PathVariable("clientId") String clientIdentifier,
			@RequestBody PutAnyOrgM2mRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		if (body.allowAnyOrgM2m() == null) {
			throw new OrganizationValidationException("allowAnyOrgM2m is required");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		OAuth2Client client = resolveClient(realm.id(), clientIdentifier);
		OAuth2Client updated = this.organizationService.updateAnyOrgM2m(
				realm.id(), client.id(), body.allowAnyOrgM2m());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ANY_ORGANIZATION_M2M_ACCESS_UPDATED,
				"OAUTH2_CLIENT",
				updated.id().toString(),
				request,
				"client=" + updated.clientId() + ", allowAnyOrgM2m=" + updated.allowAnyOrgM2m()
		);
		return AnyOrgM2mClientResponse.from(updated);
	}

	@GetMapping("/{orgId}")
	public OrganizationDetailResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		Map<String, String> metadata = this.organizationService.findMetadataMap(realm.id(), org.id());
		return OrganizationDetailResponse.from(org, metadata);
	}

	@PatchMapping(path = "/{orgId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public OrganizationResponse patch(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody PatchOrganizationRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization existing = resolveOrganization(realm.id(), orgIdentifier);
		String targetName = body.name() != null ? body.name() : existing.name();
		String targetDisplayName = body.displayName() != null ? body.displayName() : existing.displayName();
		Organization updated = this.organizationService.updateBasicInfo(
				realm.id(), existing.id(), targetName, targetDisplayName);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_UPDATED,
				"ORGANIZATION",
				updated.id().toString(),
				request,
				updated.publicId() + " (" + updated.name() + ")"
		);
		return OrganizationResponse.from(updated);
	}

	@DeleteMapping("/{orgId}")
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization existing = resolveOrganization(realm.id(), orgIdentifier);
		this.organizationService.delete(realm.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_DELETED,
				"ORGANIZATION",
				existing.id().toString(),
				request,
				existing.publicId() + " (" + existing.name() + ")"
		);
		return ResponseEntity.noContent().build();
	}

	// --- Branding ---

	@PutMapping(path = "/{orgId}/branding", consumes = MediaType.APPLICATION_JSON_VALUE)
	public OrganizationResponse updateBranding(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody PutOrganizationBrandingRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization existing = resolveOrganization(realm.id(), orgIdentifier);
		Organization updated = this.organizationService.updateBranding(
				realm.id(),
				existing.id(),
				body.logoUrl(),
				body.primaryColor(),
				body.pageBackgroundColor()
		);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_BRANDING_UPDATED,
				"ORGANIZATION",
				updated.id().toString(),
				request,
				updated.publicId()
		);
		return OrganizationResponse.from(updated);
	}

	// --- Metadata ---

	@GetMapping("/{orgId}/metadata")
	public Map<String, String> getMetadata(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		return this.organizationService.findMetadataMap(realm.id(), org.id());
	}

	@PutMapping(path = "/{orgId}/metadata", consumes = MediaType.APPLICATION_JSON_VALUE)
	public Map<String, String> replaceMetadata(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody Map<String, String> body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		Map<String, String> updated = this.organizationService.replaceMetadata(realm.id(), org.id(), body);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_METADATA_UPDATED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " metadata replaced (" + updated.size() + " keys)"
		);
		return updated;
	}

	@PutMapping(path = "/{orgId}/metadata/{key}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public Map<String, String> upsertMetadata(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("key") String key,
			@RequestBody PutMetadataEntryRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		Map<String, String> updated = this.organizationService.upsertMetadata(realm.id(), org.id(), key, body.value());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_METADATA_UPDATED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " metadata key=" + key.trim()
		);
		return updated;
	}

	@DeleteMapping("/{orgId}/metadata/{key}")
	public ResponseEntity<Void> deleteMetadata(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("key") String key,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		boolean deleted = this.organizationService.deleteMetadata(realm.id(), org.id(), key);
		if (!deleted) {
			throw new OrganizationNotFoundException("Organization metadata key not found: " + key);
		}
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_METADATA_UPDATED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " metadata deleted key=" + key.trim()
		);
		return ResponseEntity.noContent().build();
	}

	// --- Roles ---

	@GetMapping("/{orgId}/roles")
	public List<OrganizationRoleResponse> listRoles(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		List<OrganizationRoleSummary> summaries = this.organizationService.findRoleSummaries(realm.id(), org.id());
		return summaries.stream().map(OrganizationRoleResponse::from).toList();
	}

	@PostMapping(path = "/{orgId}/roles", consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<OrganizationRoleResponse> createRole(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody CreateOrganizationRoleRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationRole created = this.organizationService.createRole(
				realm.id(), org.id(), body.name(), body.description());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_ROLE_CREATED,
				"ORGANIZATION_ROLE",
				created.id().toString(),
				request,
				org.publicId() + " role=" + created.name()
		);
		URI location = URI.create("/api/v1/realms/" + UriUtils.encodePathSegment(realm.name(), UTF_8)
				+ "/organizations/" + UriUtils.encodePathSegment(org.publicId(), UTF_8)
				+ "/roles/" + created.id());
		return ResponseEntity.created(location).body(OrganizationRoleResponse.from(created));
	}

	@PatchMapping(path = "/{orgId}/roles/{roleId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public OrganizationRoleResponse updateRole(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("roleId") UUID roleId,
			@RequestBody PatchOrganizationRoleRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationRole existing = this.organizationService.getRoleById(realm.id(), org.id(), roleId);
		String targetName = body.name() != null ? body.name() : existing.name();
		String targetDescription = body.description() != null ? body.description() : existing.description();
		OrganizationRole updated = this.organizationService.updateRole(
				realm.id(), org.id(), existing.id(), targetName, targetDescription);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_ROLE_UPDATED,
				"ORGANIZATION_ROLE",
				updated.id().toString(),
				request,
				org.publicId() + " role=" + updated.name()
		);
		return OrganizationRoleResponse.from(updated);
	}

	@DeleteMapping("/{orgId}/roles/{roleId}")
	public ResponseEntity<Void> deleteRole(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("roleId") UUID roleId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationRole existing = this.organizationService.getRoleById(realm.id(), org.id(), roleId);
		this.organizationService.deleteRole(realm.id(), org.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_ROLE_DELETED,
				"ORGANIZATION_ROLE",
				existing.id().toString(),
				request,
				org.publicId() + " role=" + existing.name()
		);
		return ResponseEntity.noContent().build();
	}

	// --- Members ---

	@GetMapping("/{orgId}/members")
	public OrganizationMemberPageResponse listMembers(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestParam(name = "q", required = false) String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationMemberPage memberPage = this.organizationService.findMembersPage(
				realm.id(), org.id(), query, page, size);
		return OrganizationMemberPageResponse.from(memberPage);
	}

	@PostMapping(path = "/{orgId}/members", consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<OrganizationMemberResponse> addMember(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody AddOrganizationMemberRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		if (body.userId() == null) {
			throw new OrganizationValidationException("userId is required");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationMemberView member = this.organizationService.addMember(
				realm.id(), org.id(), body.userId(), body.roleIds());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_MEMBER_ADDED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " user=" + member.user().username()
		);
		URI location = URI.create("/api/v1/realms/" + UriUtils.encodePathSegment(realm.name(), UTF_8)
				+ "/organizations/" + UriUtils.encodePathSegment(org.publicId(), UTF_8)
				+ "/members/" + member.user().id());
		return ResponseEntity.created(location).body(OrganizationMemberResponse.from(member));
	}

	@GetMapping("/{orgId}/members/{userId}")
	public OrganizationMemberResponse getMember(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("userId") UUID userId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		return OrganizationMemberResponse.from(this.organizationService.getMember(realm.id(), org.id(), userId));
	}

	@PutMapping(path = "/{orgId}/members/{userId}/roles", consumes = MediaType.APPLICATION_JSON_VALUE)
	public OrganizationMemberResponse setMemberRoles(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("userId") UUID userId,
			@RequestBody PutOrganizationRoleIdsRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationMemberView updated = this.organizationService.setMemberRoles(
				realm.id(), org.id(), userId, body.roleIds());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_MEMBER_ROLES_UPDATED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " user=" + updated.user().username()
		);
		return OrganizationMemberResponse.from(updated);
	}

	@DeleteMapping("/{orgId}/members/{userId}")
	public ResponseEntity<Void> removeMember(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("userId") UUID userId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		boolean removed = this.organizationService.removeMember(realm.id(), org.id(), userId);
		if (!removed) {
			throw new UserNotFoundException("User is not a member of organization: " + userId);
		}
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_MEMBER_REMOVED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " userId=" + userId
		);
		return ResponseEntity.noContent().build();
	}

	// --- Groups ---

	@GetMapping("/{orgId}/groups")
	public List<OrganizationGroupResponse> listGroups(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		return this.organizationService.findLinkedGroups(realm.id(), org.id()).stream()
				.map(OrganizationGroupResponse::from)
				.toList();
	}

	@PostMapping(path = "/{orgId}/groups", consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<OrganizationGroupResponse> linkGroup(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody LinkOrganizationGroupRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		if (body.groupId() == null) {
			throw new OrganizationValidationException("groupId is required");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationGroupView view = this.organizationService.linkGroup(
				realm.id(), org.id(), body.groupId(), body.roleIds());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_GROUP_LINKED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " group=" + view.group().name()
		);
		URI location = URI.create("/api/v1/realms/" + UriUtils.encodePathSegment(realm.name(), UTF_8)
				+ "/organizations/" + UriUtils.encodePathSegment(org.publicId(), UTF_8)
				+ "/groups/" + view.group().id());
		return ResponseEntity.created(location).body(OrganizationGroupResponse.from(view));
	}

	@PutMapping(path = "/{orgId}/groups/{groupId}/roles", consumes = MediaType.APPLICATION_JSON_VALUE)
	public OrganizationGroupResponse setGroupRoles(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("groupId") UUID groupId,
			@RequestBody PutOrganizationRoleIdsRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationGroupView updated = this.organizationService.setGroupRoles(
				realm.id(), org.id(), groupId, body.roleIds());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_GROUP_ROLES_UPDATED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " group=" + updated.group().name()
		);
		return OrganizationGroupResponse.from(updated);
	}

	@DeleteMapping("/{orgId}/groups/{groupId}")
	public ResponseEntity<Void> unlinkGroup(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("groupId") UUID groupId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		boolean unlinked = this.organizationService.unlinkGroup(realm.id(), org.id(), groupId);
		if (!unlinked) {
			throw new GroupNotFoundException("Group is not linked to organization: " + groupId);
		}
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_GROUP_UNLINKED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " groupId=" + groupId
		);
		return ResponseEntity.noContent().build();
	}

	// --- Connections ---

	@GetMapping("/{orgId}/connections")
	public OrganizationConnectionsResponse getConnections(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		return OrganizationConnectionsResponse.from(
				this.organizationService.getConnectionsView(realm.id(), org.id()));
	}

	@PostMapping(path = "/{orgId}/connections", consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<OrganizationConnectionResponse> addConnection(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody AddOrganizationConnectionRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		boolean enabled = body.enabled() == null || body.enabled();
		OrganizationConnection created = this.organizationService.addConnection(
				realm.id(), org.id(), body.connectionType(), body.idpId(), enabled);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_CONNECTION_ADDED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " connection=" + created.connectionKey()
		);
		URI location = URI.create("/api/v1/realms/" + UriUtils.encodePathSegment(realm.name(), UTF_8)
				+ "/organizations/" + UriUtils.encodePathSegment(org.publicId(), UTF_8)
				+ "/connections/" + created.id());
		return ResponseEntity.created(location).body(OrganizationConnectionResponse.from(created));
	}

	@PatchMapping(path = "/{orgId}/connections/{connectionId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	public OrganizationConnectionResponse toggleConnection(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("connectionId") UUID connectionId,
			@RequestBody PatchOrganizationConnectionRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		if (body.enabled() == null) {
			throw new OrganizationValidationException("enabled is required");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OrganizationConnection updated = this.organizationService.setConnectionEnabled(
				realm.id(), org.id(), connectionId, body.enabled());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_CONNECTION_TOGGLED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " connection=" + updated.connectionKey() + ", enabled=" + updated.enabled()
		);
		return OrganizationConnectionResponse.from(updated);
	}

	@DeleteMapping("/{orgId}/connections/{connectionId}")
	public ResponseEntity<Void> removeConnection(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("connectionId") UUID connectionId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		this.organizationService.removeConnection(realm.id(), org.id(), connectionId);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_CONNECTION_REMOVED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " connectionId=" + connectionId
		);
		return ResponseEntity.noContent().build();
	}

	// --- Applications ---

	@GetMapping("/{orgId}/applications")
	public OrganizationApplicationsResponse getApplications(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		return OrganizationApplicationsResponse.from(
				this.organizationService.getApplicationsView(realm.id(), org.id()));
	}

	@PutMapping(path = "/{orgId}/applications/policy", consumes = MediaType.APPLICATION_JSON_VALUE)
	public OrganizationApplicationsResponse updateApplicationPolicy(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody PutApplicationPolicyRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		ThirdPartyAccessPolicy policy = body.thirdPartyAccessPolicy() != null
				? body.thirdPartyAccessPolicy()
				: org.thirdPartyAccessPolicy();
		boolean perApp = body.perAppAccessEnabled() != null
				? body.perAppAccessEnabled()
				: org.perAppAccessEnabled();
		this.organizationService.updateApplicationPolicy(realm.id(), org.id(), policy, perApp);
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_APPLICATION_POLICY_UPDATED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " thirdParty=" + policy.name() + ", perApp=" + perApp
		);
		return OrganizationApplicationsResponse.from(
				this.organizationService.getApplicationsView(realm.id(), org.id()));
	}

	@PostMapping(path = "/{orgId}/applications", consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<OrganizationApplicationsResponse> addApplication(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@RequestBody AddOrganizationApplicationRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		requireBody(body);
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OAuth2Client client;
		if (body.registeredClientId() != null) {
			client = this.clientService.getById(realm.id(), body.registeredClientId());
		}
		else if (body.clientId() != null && !body.clientId().isBlank()) {
			client = resolveClient(realm.id(), body.clientId());
		}
		else {
			throw new OrganizationValidationException("registeredClientId or clientId is required");
		}
		OrganizationApplicationsView view = this.organizationService.addApplication(
				realm.id(), org.id(), client.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_APPLICATION_ADDED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " client=" + client.clientId()
		);
		URI location = URI.create("/api/v1/realms/" + UriUtils.encodePathSegment(realm.name(), UTF_8)
				+ "/organizations/" + UriUtils.encodePathSegment(org.publicId(), UTF_8)
				+ "/applications/" + client.id());
		return ResponseEntity.created(location).body(OrganizationApplicationsResponse.from(view));
	}

	@DeleteMapping("/{orgId}/applications/{clientId}")
	public ResponseEntity<Void> removeApplication(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("clientId") String clientIdentifier,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OAuth2Client client = resolveClient(realm.id(), clientIdentifier);
		boolean removed = this.organizationService.removeApplication(realm.id(), org.id(), client.id());
		if (!removed) {
			throw new OAuth2ClientNotFoundException("Application is not assigned to organization: " + clientIdentifier);
		}
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_APPLICATION_REMOVED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " client=" + client.clientId()
		);
		return ResponseEntity.noContent().build();
	}

	// --- M2M Access ---

	@GetMapping("/{orgId}/m2m-access")
	public OrganizationM2mResponse listM2mAccess(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		return OrganizationM2mResponse.from(this.organizationService.findM2mClientsView(realm.id(), org.id()));
	}

	@PutMapping("/{orgId}/m2m-access/{clientId}")
	public OrganizationM2mClientResponse grantM2mAccess(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("clientId") String clientIdentifier,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OAuth2Client client = resolveClient(realm.id(), clientIdentifier);
		OAuth2Client granted = this.organizationService.grantM2mAccess(realm.id(), org.id(), client.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_M2M_ACCESS_GRANTED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " client=" + granted.clientId()
		);
		OrganizationM2mView view = this.organizationService.findM2mClientsView(realm.id(), org.id());
		OrganizationM2mClientItem item = view.clients().stream()
				.filter(candidate -> candidate.client().id().equals(granted.id()))
				.findFirst()
				.orElse(new OrganizationM2mClientItem(granted, true, granted.allowAnyOrgM2m(), granted.enabled()));
		return OrganizationM2mClientResponse.from(item);
	}

	@DeleteMapping("/{orgId}/m2m-access/{clientId}")
	public ResponseEntity<Void> revokeM2mAccess(
			@PathVariable("realm") String realmSlug,
			@PathVariable("orgId") String orgIdentifier,
			@PathVariable("clientId") String clientIdentifier,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		Organization org = resolveOrganization(realm.id(), orgIdentifier);
		OAuth2Client client = resolveClient(realm.id(), clientIdentifier);
		boolean revoked = this.organizationService.revokeM2mAccess(realm.id(), org.id(), client.id());
		if (!revoked) {
			throw new OAuth2ClientNotFoundException("M2M access grant not found for client: " + clientIdentifier);
		}
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.ORGANIZATION_M2M_ACCESS_REVOKED,
				"ORGANIZATION",
				org.id().toString(),
				request,
				org.publicId() + " client=" + client.clientId()
		);
		return ResponseEntity.noContent().build();
	}

	// --- Helpers ---

	private Organization resolveOrganization(UUID realmId, String identifier) {
		return this.organizationService.findByIdentifier(realmId, identifier)
				.orElseThrow(() -> new OrganizationNotFoundException("Organization not found: " + identifier));
	}

	private OAuth2Client resolveClient(UUID realmId, String clientIdentifier) {
		if (clientIdentifier == null || clientIdentifier.isBlank()) {
			throw new OAuth2ClientNotFoundException("OAuth2 client not found");
		}
		String trimmed = clientIdentifier.trim();
		UUID parsedId = tryParseUuid(trimmed);
		if (parsedId != null) {
			Optional<OAuth2Client> byId = this.clientService.findById(realmId, parsedId);
			if (byId.isPresent()) {
				return byId.get();
			}
		}
		return this.clientService.findByClientId(realmId, trimmed)
				.orElseThrow(() -> new OAuth2ClientNotFoundException("OAuth2 client not found: " + clientIdentifier));
	}

	private static UUID tryParseUuid(String raw) {
		if (raw.length() != 36) {
			return null;
		}
		try {
			return UUID.fromString(raw);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	private static void requireBody(Object body) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
	}

}
