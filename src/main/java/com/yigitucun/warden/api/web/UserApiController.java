package com.yigitucun.warden.api.web;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.stream.Collectors;

import com.yigitucun.warden.api.web.dto.UserApiDtos.BulkUserImportResponse;
import com.yigitucun.warden.api.web.dto.UserApiDtos.CreateUserRequest;
import com.yigitucun.warden.api.web.dto.UserApiDtos.LinkedIdentityResponse;
import com.yigitucun.warden.api.web.dto.UserApiDtos.PatchUserRequest;
import com.yigitucun.warden.api.web.dto.UserApiDtos.ResetPasswordRequest;
import com.yigitucun.warden.api.web.dto.UserApiDtos.UserPageResponse;
import com.yigitucun.warden.api.web.dto.UserApiDtos.UserResponse;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.application.InheritedUserRole;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.FederatedIdentityService.AdminUnlinkResult;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserMetadataUpdateResult;
import com.yigitucun.warden.user.application.UserMetadataValidator;
import com.yigitucun.warden.user.application.UserPage;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.userimport.application.BulkImportConflictMode;
import com.yigitucun.warden.userimport.application.BulkImportFormat;
import com.yigitucun.warden.userimport.application.BulkUserImportResult;
import com.yigitucun.warden.userimport.application.BulkUserImportService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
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

@RestController
@RequestMapping(path = "/api/v1/realms/{realm}/users", produces = MediaType.APPLICATION_JSON_VALUE)
public class UserApiController {

	private final RealmService realmService;
	private final UserService userService;
	private final CredentialService credentialService;
	private final TotpMfaService totpMfaService;
	private final TrustedDeviceService trustedDeviceService;
	private final RoleService roleService;
	private final GroupService groupService;
	private final PermissionService permissionService;
	private final UserSessionService userSessionService;
	private final FederatedIdentityService federatedIdentityService;
	private final IdentityProviderService identityProviderService;
	private final BulkUserImportService bulkUserImportService;
	private final AdminApiAuditHelper auditHelper;

	public UserApiController(
			RealmService realmService,
			UserService userService,
			CredentialService credentialService,
			TotpMfaService totpMfaService,
			TrustedDeviceService trustedDeviceService,
			RoleService roleService,
			GroupService groupService,
			PermissionService permissionService,
			UserSessionService userSessionService,
			FederatedIdentityService federatedIdentityService,
			IdentityProviderService identityProviderService,
			BulkUserImportService bulkUserImportService,
			AdminApiAuditHelper auditHelper
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.credentialService = credentialService;
		this.totpMfaService = totpMfaService;
		this.trustedDeviceService = trustedDeviceService;
		this.roleService = roleService;
		this.groupService = groupService;
		this.permissionService = permissionService;
		this.userSessionService = userSessionService;
		this.federatedIdentityService = federatedIdentityService;
		this.identityProviderService = identityProviderService;
		this.bulkUserImportService = bulkUserImportService;
		this.auditHelper = auditHelper;
	}

	@GetMapping
	public UserPageResponse list(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "q", required = false) String query,
			@RequestParam(name = "page", defaultValue = "0") int page,
			@RequestParam(name = "size", defaultValue = "25") int size
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		UserPage userPage = this.userService.findPageByRealm(realm.id(), query, page, size);
		return UserPageResponse.from(userPage);
	}

	@PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public ResponseEntity<UserResponse> create(
			@PathVariable("realm") String realmSlug,
			@RequestBody CreateUserRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		boolean passwordProvided = body.password() != null && !body.password().isEmpty();
		if (passwordProvided) {
			this.credentialService.validatePassword(realm.id(), body.password());
		}

		User created = this.userService.create(
				realm.id(),
				body.username(),
				body.email(),
				body.firstName(),
				body.lastName()
		);
		if (passwordProvided) {
			this.credentialService.setPassword(realm.id(), created.id(), body.password());
		}
		if (Boolean.FALSE.equals(body.enabled())) {
			created = this.userService.setEnabled(realm.id(), created.id(), false);
		}
		if (Boolean.TRUE.equals(body.emailVerified())) {
			created = this.userService.setEmailVerified(realm.id(), created.id(), true);
		}
		if (body.publicMetadata() != null || body.privateMetadata() != null) {
			String publicJson = body.publicMetadata() != null
					? UserMetadataValidator.validateAndNormalizeMap(body.publicMetadata(), "publicMetadata")
					: null;
			String privateJson = body.privateMetadata() != null
					? UserMetadataValidator.validateAndNormalizeMap(body.privateMetadata(), "privateMetadata")
					: null;
			UserMetadataUpdateResult metaResult =
					this.userService.updateMetadata(realm.id(), created.id(), publicJson, privateJson);
			created = metaResult.user();
			if (metaResult.hasChanges()) {
				this.auditHelper.record(
						realm.id(),
						authentication,
						AuditAction.USER_METADATA_UPDATED,
						"USER",
						created.id().toString(),
						request,
						metaResult.auditDetails()
				);
			}
		}

		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.USER_CREATED,
				"USER",
				created.id().toString(),
				request,
				created.username()
		);
		URI location = URI.create("/api/v1/realms/" + realm.name() + "/users/" + created.id());
		return ResponseEntity.created(location).body(toUserResponse(realm, created));
	}

	@PostMapping(path = "/import", consumes = { MediaType.APPLICATION_JSON_VALUE, "text/csv" })
	public ResponseEntity<BulkUserImportResponse> importUsers(
			@PathVariable("realm") String realmSlug,
			@RequestParam(name = "dryRun", defaultValue = "false") boolean dryRun,
			@RequestParam(name = "conflictMode", defaultValue = "SKIP") String conflictModeParam,
			@RequestBody byte[] payloadBytes,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		BulkImportConflictMode conflictMode = BulkImportConflictMode.parse(conflictModeParam);
		String contentType = request.getContentType();
		BulkImportFormat format = resolveImportFormat(contentType);

		BulkUserImportResult result = this.bulkUserImportService.importUsers(
				realm.id(), format, payloadBytes, conflictMode, dryRun);

		if (result.hasChanges()) {
			this.auditHelper.record(
					realm.id(),
					authentication,
					AuditAction.USERS_BULK_IMPORTED,
					"USER",
					realm.name(),
					request,
					result.auditDetails()
			);
		}

		HttpStatus status = (!dryRun && conflictMode == BulkImportConflictMode.FAIL && result.failed() > 0)
				? HttpStatus.UNPROCESSABLE_CONTENT
				: HttpStatus.OK;
		return ResponseEntity.status(status).body(BulkUserImportResponse.from(result));
	}

	private static BulkImportFormat resolveImportFormat(String contentType) {
		if (contentType != null && contentType.toLowerCase(java.util.Locale.ROOT).startsWith("text/csv")) {
			return BulkImportFormat.CSV;
		}
		return BulkImportFormat.JSON;
	}

	@GetMapping("/{userId}")
	public UserResponse get(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		return toUserResponse(realm, user);
	}

	@PatchMapping(path = "/{userId}", consumes = MediaType.APPLICATION_JSON_VALUE)
	@Transactional
	public UserResponse patch(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			@RequestBody PatchUserRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		User current = this.userService.getById(realm.id(), userId);

		boolean profileUpdated = false;
		if (body.email() != null || body.firstName() != null || body.lastName() != null) {
			String nextEmail = body.email() != null ? body.email() : current.email();
			String nextFirstName = body.firstName() != null ? body.firstName() : current.firstName();
			String nextLastName = body.lastName() != null ? body.lastName() : current.lastName();
			current = this.userService.updateProfile(realm.id(), current.id(), nextEmail, nextFirstName, nextLastName);
			profileUpdated = true;
		}
		if (body.emailVerified() != null) {
			current = this.userService.setEmailVerified(realm.id(), current.id(), body.emailVerified());
			profileUpdated = true;
		}
		if (profileUpdated) {
			this.auditHelper.record(
					realm.id(),
					authentication,
					AuditAction.USER_UPDATED,
					"USER",
					current.id().toString(),
					request,
					current.username()
			);
		}
		if (body.publicMetadata() != null || body.privateMetadata() != null) {
			String publicJson = body.publicMetadata() != null
					? UserMetadataValidator.validateAndNormalizeMap(body.publicMetadata(), "publicMetadata")
					: null;
			String privateJson = body.privateMetadata() != null
					? UserMetadataValidator.validateAndNormalizeMap(body.privateMetadata(), "privateMetadata")
					: null;
			UserMetadataUpdateResult metaResult =
					this.userService.updateMetadata(realm.id(), current.id(), publicJson, privateJson);
			current = metaResult.user();
			if (metaResult.hasChanges()) {
				this.auditHelper.record(
						realm.id(),
						authentication,
						AuditAction.USER_METADATA_UPDATED,
						"USER",
						current.id().toString(),
						request,
						metaResult.auditDetails()
				);
			}
		}
		if (body.enabled() != null && body.enabled() != current.enabled()) {
			current = this.userService.setEnabled(realm.id(), current.id(), body.enabled());
			if (!current.enabled()) {
				this.userSessionService.revokeAllUserSessions(realm.id(), current.id());
			}
			this.auditHelper.record(
					realm.id(),
					authentication,
					current.enabled() ? AuditAction.USER_ENABLED : AuditAction.USER_DISABLED,
					"USER",
					current.id().toString(),
					request,
					current.username()
			);
		}
		return toUserResponse(realm, current);
	}

	@DeleteMapping("/{userId}")
	@Transactional
	public ResponseEntity<Void> delete(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User existing = this.userService.getById(realm.id(), userId);
		this.credentialService.deleteAllForUser(realm.id(), existing.id());
		this.userService.delete(realm.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.USER_DELETED,
				"USER",
				existing.id().toString(),
				request,
				existing.username()
		);
		return ResponseEntity.noContent().build();
	}

	@PutMapping(path = "/{userId}/password", consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<Void> resetPassword(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			@RequestBody ResetPasswordRequest body,
			Authentication authentication,
			HttpServletRequest request
	) {
		if (body == null) {
			throw new IllegalArgumentException("Request body must not be null");
		}
		Realm realm = this.realmService.getByName(realmSlug);
		User existing = this.userService.getById(realm.id(), userId);
		// Admin reset allows override when needed for recovery, while CredentialService still archives history.
		this.credentialService.setPassword(realm.id(), existing.id(), body.password());
		this.trustedDeviceService.revokeAllDevices(realm.id(), existing.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.USER_PASSWORD_RESET,
				"USER",
				existing.id().toString(),
				request,
				existing.username()
		);
		return ResponseEntity.noContent().build();
	}

	@PutMapping("/{userId}/roles/{roleName}")
	public UserResponse assignRole(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			@PathVariable("roleName") String roleName,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		Role role = this.roleService.findByName(realm.id(), roleName)
				.orElseThrow(() -> new RoleNotFoundException("Role not found: " + roleName));
		this.roleService.assignRoleToUser(realm.id(), user.id(), role.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.USER_ROLE_ASSIGNED,
				"USER",
				user.id().toString(),
				request,
				role.name()
		);
		return toUserResponse(realm, user);
	}

	@DeleteMapping("/{userId}/roles/{roleName}")
	public ResponseEntity<Void> revokeRole(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			@PathVariable("roleName") String roleName,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		Role role = this.roleService.findByName(realm.id(), roleName)
				.orElseThrow(() -> new RoleNotFoundException("Role not found: " + roleName));
		this.roleService.removeRoleFromUser(realm.id(), user.id(), role.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.USER_ROLE_REVOKED,
				"USER",
				user.id().toString(),
				request,
				role.name()
		);
		return ResponseEntity.noContent().build();
	}

	@PutMapping("/{userId}/groups/{groupName}")
	public UserResponse addGroup(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			@PathVariable("groupName") String groupName,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		Group group = this.groupService.findByName(realm.id(), groupName)
				.orElseThrow(() -> new GroupNotFoundException("Group not found: " + groupName));
		this.groupService.addMember(realm.id(), group.id(), user.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.GROUP_MEMBER_ADDED,
				"GROUP",
				group.id().toString(),
				request,
				group.name() + ": " + user.username()
		);
		return toUserResponse(realm, user);
	}

	@DeleteMapping("/{userId}/groups/{groupName}")
	public ResponseEntity<Void> removeGroup(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			@PathVariable("groupName") String groupName,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		Group group = this.groupService.findByName(realm.id(), groupName)
				.orElseThrow(() -> new GroupNotFoundException("Group not found: " + groupName));
		this.groupService.removeMember(realm.id(), group.id(), user.id());
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.GROUP_MEMBER_REMOVED,
				"GROUP",
				group.id().toString(),
				request,
				group.name() + ": " + user.username()
		);
		return ResponseEntity.noContent().build();
	}

	@GetMapping("/{userId}/permissions")
	public List<String> getEffectivePermissions(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		return this.permissionService.findEffectivePermissionNamesByUser(realm.id(), user.id());
	}

	@GetMapping("/{userId}/identities")
	public List<LinkedIdentityResponse> listIdentities(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		List<FederatedIdentity> links = this.federatedIdentityService.findAllByUser(realm.id(), user.id());
		if (links.isEmpty()) {
			return List.of();
		}
		Map<UUID, IdentityProvider> providersById = this.identityProviderService.findAllByRealm(realm.id()).stream()
				.collect(Collectors.toMap(IdentityProvider::id, p -> p));
		return links.stream()
				.map(link -> {
					IdentityProvider provider = providersById.get(link.providerId());
					return new LinkedIdentityResponse(
							link.id(),
							link.providerId(),
							provider != null ? provider.alias() : "unknown",
							provider != null ? provider.displayName() : link.providerId().toString(),
							provider != null ? provider.providerType().name() : "UNKNOWN",
							link.externalUserId(),
							link.externalEmail(),
							link.externalUsername(),
							link.createdAt(),
							link.lastUsedAt()
					);
				})
				.toList();
	}

	@DeleteMapping("/{userId}/identities/{identityId}")
	public ResponseEntity<Void> unlinkIdentity(
			@PathVariable("realm") String realmSlug,
			@PathVariable("userId") UUID userId,
			@PathVariable("identityId") UUID identityId,
			Authentication authentication,
			HttpServletRequest request
	) {
		Realm realm = this.realmService.getByName(realmSlug);
		User user = this.userService.getById(realm.id(), userId);
		AdminUnlinkResult result = this.federatedIdentityService.unlinkIdentityByAdmin(
				realm.id(), user.id(), identityId);
		FederatedIdentity unlinked = result.unlinkedIdentity();
		IdentityProvider provider = this.identityProviderService.findById(realm.id(), unlinked.providerId())
				.orElse(null);
		String providerAlias = provider != null ? provider.alias() : unlinked.providerId().toString();
		String details = "provider=" + providerAlias
				+ ", providerId=" + unlinked.providerId()
				+ ", targetUserId=" + user.id()
				+ (result.removedLastAuthMethod() ? ", removedLastAuthMethod=true" : "");
		this.auditHelper.record(
				realm.id(),
				authentication,
				AuditAction.FEDERATED_IDENTITY_UNLINKED,
				"USER",
				user.id().toString(),
				request,
				details
		);
		return ResponseEntity.noContent().build();
	}

	private UserResponse toUserResponse(Realm realm, User user) {
		boolean hasPassword = this.credentialService.hasPassword(realm.id(), user.id());
		boolean mfaEnabled = this.totpMfaService.isMfaEnabled(realm.id(), user.id());
		List<String> roles = this.roleService.findRoleNamesByUser(realm.id(), user.id());
		List<String> groups = this.groupService.findGroupNamesByUser(realm.id(), user.id());
		List<InheritedUserRole> inheritedRoles = this.groupService.findInheritedRolesByUser(realm.id(), user.id());
		Set<String> effectiveRoleSet = new TreeSet<>(roles);
		for (InheritedUserRole inherited : inheritedRoles) {
			effectiveRoleSet.add(inherited.role().name());
		}
		List<String> effectiveRoles = List.copyOf(effectiveRoleSet);
		List<String> effectivePermissions = this.permissionService.findEffectivePermissionNamesByUser(realm.id(), user.id());
		return UserResponse.from(user, hasPassword, mfaEnabled, roles, groups, effectiveRoles, effectivePermissions);
	}

}
