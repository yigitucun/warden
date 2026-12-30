package com.yigitucun.warden.invitation.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.invitation.domain.UserInvitation;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import com.yigitucun.warden.invitation.infrastructure.UserInvitationRepository;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;

import static com.yigitucun.warden.invitation.application.InvitationSupport.MAX_INVITER_NAME_LENGTH;
import static com.yigitucun.warden.invitation.application.InvitationSupport.TARGET_TYPE;
import static com.yigitucun.warden.invitation.application.InvitationSupport.createWriteTx;
import static com.yigitucun.warden.invitation.application.InvitationSupport.generateRawToken;
import static com.yigitucun.warden.invitation.application.InvitationSupport.normalizeAndValidateEmail;
import static com.yigitucun.warden.invitation.application.InvitationSupport.now;
import static com.yigitucun.warden.invitation.application.InvitationSupport.requireOrgId;
import static com.yigitucun.warden.invitation.application.InvitationSupport.requireOrganizationLookup;
import static com.yigitucun.warden.invitation.application.InvitationSupport.requireRealm;
import static com.yigitucun.warden.invitation.application.InvitationSupport.sha256Hex;
import static com.yigitucun.warden.invitation.application.InvitationSupport.trimToNull;

@Component
class InvitationIssuanceService {

	private final UserInvitationRepository repository;
	private final InvitationEmailDispatcher emailDispatcher;
	private final UserService userService;
	private final RoleService roleService;
	private final OAuth2ClientService oauth2ClientService;
	private final AuditLogService auditLogService;
	private final @Nullable OrganizationLookup organizationLookup;
	private final TransactionOperations writeTx;

	InvitationIssuanceService(
			UserInvitationRepository repository,
			InvitationEmailDispatcher emailDispatcher,
			UserService userService,
			RoleService roleService,
			OAuth2ClientService oauth2ClientService,
			AuditLogService auditLogService,
			@Nullable OrganizationLookup organizationLookup,
			@Nullable PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.emailDispatcher = emailDispatcher;
		this.userService = userService;
		this.roleService = roleService;
		this.oauth2ClientService = oauth2ClientService;
		this.auditLogService = auditLogService;
		this.organizationLookup = organizationLookup;
		this.writeTx = createWriteTx(transactionManager);
	}

	IssuedUserInvitation createInvitation(
			Realm realm,
			String email,
			Collection<UUID> roleIds,
			String clientId,
			UUID inviterUserId,
			String inviterName,
			String ipAddress,
			String userAgent,
			boolean recordAudit,
			SecureRandom secureRandom,
			Clock clock
	) {
		requireRealm(realm);
		String normalizedEmail = normalizeAndValidateEmail(email);
		Instant now = now(clock);
		String safeInviterName = trimToNull(inviterName, MAX_INVITER_NAME_LENGTH);
		String rawToken = generateRawToken(secureRandom);
		String tokenHash = sha256Hex(rawToken);

		PreparedSingle prepared = this.writeTx.execute(status -> {
			this.emailDispatcher.requireEmailDeliveryReady(realm.id());
			String validatedClientId = validateClientId(realm.id(), clientId);
			List<Role> validatedRoles = resolveRoles(realm.id(), roleIds);
			if (this.userService.findByEmail(realm.id(), normalizedEmail).isPresent()) {
				throw new UserInvitationConflictException("A user with this email address already exists in the realm");
			}
			if (this.repository.existsActivePendingByRealmIdAndEmail(realm.id(), normalizedEmail, now)) {
				throw new UserInvitationConflictException("An active invitation already exists for this email address");
			}
			int ttlSeconds = this.emailDispatcher.resolveTtlSeconds(realm.id());
			Instant expiresAt = now.plusSeconds(ttlSeconds);
			UUID validInviterUserId = resolveInviterUserIdInRealm(realm.id(), inviterUserId);
			List<UUID> validatedRoleIds = validatedRoles.stream().map(Role::id).toList();
			List<String> validatedRoleNames = validatedRoles.stream().map(Role::name).toList();
			UserInvitation saved = this.repository.insert(
					UserInvitation.create(
							realm.id(),
							normalizedEmail,
							tokenHash,
							validatedClientId,
							validInviterUserId,
							safeInviterName,
							expiresAt,
							now
					),
					validatedRoleIds
			);
			return new PreparedSingle(null, saved, validatedClientId, validatedRoleIds, validatedRoleNames, ttlSeconds);
		});

		return deliverSingleOrRollback(
				realm, prepared, normalizedEmail, rawToken, inviterUserId, safeInviterName,
				ipAddress, userAgent, recordAudit, now);
	}

	List<IssuedUserInvitation> createInvitationsBatch(
			Realm realm,
			List<InvitationRequest> requests,
			String clientId,
			UUID inviterUserId,
			String inviterName,
			String ipAddress,
			String userAgent,
			SecureRandom secureRandom,
			Clock clock
	) {
		requireRealm(realm);
		validateBatchRequests(requests);
		Instant now = now(clock);
		String safeInviterName = trimToNull(inviterName, MAX_INVITER_NAME_LENGTH);

		PreparedBatch prepared = this.writeTx.execute(status -> {
			this.emailDispatcher.requireEmailDeliveryReady(realm.id());
			String validatedClientId = validateClientId(realm.id(), clientId);
			Set<String> seenEmails = new LinkedHashSet<>();
			List<PreparedBatchEntry> entries = new ArrayList<>(requests.size());
			for (InvitationRequest request : requests) {
				if (request == null) {
					throw new IllegalArgumentException("Invitation entry must not be null");
				}
				String normalizedEmail = normalizeAndValidateEmail(request.email());
				if (!seenEmails.add(normalizedEmail)) {
					throw new UserInvitationConflictException("Duplicate email address in invitation batch: " + normalizedEmail);
				}
				List<Role> roles = resolveRoles(realm.id(), request.roleIds());
				entries.add(new PreparedBatchEntry(
						normalizedEmail,
						null,
						roles.stream().map(Role::id).toList(),
						roles.stream().map(Role::name).toList()
				));
			}
			for (PreparedBatchEntry entry : entries) {
				if (this.userService.findByEmail(realm.id(), entry.email()).isPresent()) {
					throw new UserInvitationConflictException("A user with email " + entry.email() + " already exists in the realm");
				}
				if (this.repository.existsActivePendingByRealmIdAndEmail(realm.id(), entry.email(), now)) {
					throw new UserInvitationConflictException("An active invitation already exists for " + entry.email());
				}
			}
			int ttlSeconds = this.emailDispatcher.resolveTtlSeconds(realm.id());
			UUID validInviterUserId = resolveInviterUserIdInRealm(realm.id(), inviterUserId);
			List<UserInvitation> savedRows = new ArrayList<>(entries.size());
			List<String> rawTokens = new ArrayList<>(entries.size());
			for (PreparedBatchEntry entry : entries) {
				String rawToken = generateRawToken(secureRandom);
				String tokenHash = sha256Hex(rawToken);
				Instant expiresAt = now.plusSeconds(ttlSeconds);
				UserInvitation saved = this.repository.insert(
						UserInvitation.create(
								realm.id(),
								entry.email(),
								tokenHash,
								validatedClientId,
								validInviterUserId,
								safeInviterName,
								expiresAt,
								now
						),
						entry.roleIds()
				);
				savedRows.add(saved);
				rawTokens.add(rawToken);
			}
			return new PreparedBatch(null, validatedClientId, ttlSeconds, savedRows, entries, rawTokens);
		});

		return deliverBatchOrRollback(realm, prepared, inviterUserId, safeInviterName, ipAddress, userAgent, now);
	}

	IssuedUserInvitation createOrgInvitation(
			Realm realm,
			UUID orgId,
			String email,
			Collection<UUID> orgRoleIds,
			String clientId,
			String connectionKey,
			UUID inviterUserId,
			String inviterName,
			String ipAddress,
			String userAgent,
			boolean recordAudit,
			SecureRandom secureRandom,
			Clock clock
	) {
		requireRealm(realm);
		requireOrgId(orgId);
		String normalizedEmail = normalizeAndValidateEmail(email);
		Instant now = now(clock);
		String safeInviterName = trimToNull(inviterName, MAX_INVITER_NAME_LENGTH);
		String rawToken = generateRawToken(secureRandom);
		String tokenHash = sha256Hex(rawToken);

		PreparedSingle prepared = this.writeTx.execute(status -> {
			Organization org = requireOrganizationLookup(this.organizationLookup).getById(realm.id(), orgId);
			this.emailDispatcher.requireEmailDeliveryReady(realm.id());
			String validatedClientId = validateOrgClientId(realm.id(), orgId, clientId);
			String validatedConnectionKey = validateConnectionKey(realm.id(), orgId, connectionKey);
			List<OrganizationRole> validatedRoles = resolveOrgRoles(realm.id(), orgId, orgRoleIds);
			if (this.repository.existsActivePendingByOrganizationAndEmail(realm.id(), orgId, normalizedEmail, now)) {
				throw new UserInvitationConflictException("An active invitation already exists for this email address in this organization");
			}
			int ttlSeconds = this.emailDispatcher.resolveTtlSeconds(realm.id());
			Instant expiresAt = now.plusSeconds(ttlSeconds);
			UUID validInviterUserId = resolveInviterUserIdInRealm(realm.id(), inviterUserId);
			List<UUID> roleIds = validatedRoles.stream().map(OrganizationRole::id).toList();
			List<String> roleNames = validatedRoles.stream().map(OrganizationRole::name).toList();
			UserInvitation saved = this.repository.insertForOrganization(
					UserInvitation.createForOrganization(
							realm.id(),
							orgId,
							normalizedEmail,
							tokenHash,
							validatedClientId,
							validatedConnectionKey,
							validInviterUserId,
							safeInviterName,
							expiresAt,
							now
					),
					roleIds
			);
			return new PreparedSingle(org, saved, validatedClientId, roleIds, roleNames, ttlSeconds);
		});

		return deliverSingleOrRollback(
				realm, prepared, normalizedEmail, rawToken, inviterUserId, safeInviterName,
				ipAddress, userAgent, recordAudit, now);
	}

	List<IssuedUserInvitation> createOrgInvitationsBatch(
			Realm realm,
			UUID orgId,
			List<InvitationRequest> requests,
			String clientId,
			String connectionKey,
			UUID inviterUserId,
			String inviterName,
			String ipAddress,
			String userAgent,
			SecureRandom secureRandom,
			Clock clock
	) {
		requireRealm(realm);
		requireOrgId(orgId);
		validateBatchRequests(requests);
		Instant now = now(clock);
		String safeInviterName = trimToNull(inviterName, MAX_INVITER_NAME_LENGTH);

		PreparedBatch prepared = this.writeTx.execute(status -> {
			Organization org = requireOrganizationLookup(this.organizationLookup).getById(realm.id(), orgId);
			this.emailDispatcher.requireEmailDeliveryReady(realm.id());
			String validatedClientId = validateOrgClientId(realm.id(), orgId, clientId);
			String defaultConnectionKey = validateConnectionKey(realm.id(), orgId, connectionKey);

			Set<String> seenEmails = new LinkedHashSet<>();
			List<PreparedBatchEntry> entries = new ArrayList<>(requests.size());
			for (InvitationRequest request : requests) {
				if (request == null) {
					throw new IllegalArgumentException("Invitation entry must not be null");
				}
				String normalizedEmail = normalizeAndValidateEmail(request.email());
				if (!seenEmails.add(normalizedEmail)) {
					throw new UserInvitationConflictException("Duplicate email address in invitation batch: " + normalizedEmail);
				}
				String itemConnectionKey = (request.connectionKey() != null && !request.connectionKey().isBlank())
						? validateConnectionKey(realm.id(), orgId, request.connectionKey())
						: defaultConnectionKey;
				Collection<UUID> requestedRoleIds = !request.orgRoleIds().isEmpty()
						? request.orgRoleIds()
						: request.roleIds();
				List<OrganizationRole> roles = resolveOrgRoles(realm.id(), orgId, requestedRoleIds);
				entries.add(new PreparedBatchEntry(
						normalizedEmail,
						itemConnectionKey,
						roles.stream().map(OrganizationRole::id).toList(),
						roles.stream().map(OrganizationRole::name).toList()
				));
			}

			for (PreparedBatchEntry entry : entries) {
				if (this.repository.existsActivePendingByOrganizationAndEmail(realm.id(), orgId, entry.email(), now)) {
					throw new UserInvitationConflictException(
							"An active invitation already exists for " + entry.email() + " in this organization");
				}
			}

			int ttlSeconds = this.emailDispatcher.resolveTtlSeconds(realm.id());
			UUID validInviterUserId = resolveInviterUserIdInRealm(realm.id(), inviterUserId);
			List<UserInvitation> savedRows = new ArrayList<>(entries.size());
			List<String> rawTokens = new ArrayList<>(entries.size());
			for (PreparedBatchEntry entry : entries) {
				String rawToken = generateRawToken(secureRandom);
				String tokenHash = sha256Hex(rawToken);
				Instant expiresAt = now.plusSeconds(ttlSeconds);
				UserInvitation saved = this.repository.insertForOrganization(
						UserInvitation.createForOrganization(
								realm.id(),
								orgId,
								entry.email(),
								tokenHash,
								validatedClientId,
								entry.connectionKey(),
								validInviterUserId,
								safeInviterName,
								expiresAt,
								now
						),
						entry.roleIds()
				);
				savedRows.add(saved);
				rawTokens.add(rawToken);
			}
			return new PreparedBatch(org, validatedClientId, ttlSeconds, savedRows, entries, rawTokens);
		});

		return deliverBatchOrRollback(realm, prepared, inviterUserId, safeInviterName, ipAddress, userAgent, now);
	}

	private IssuedUserInvitation deliverSingleOrRollback(
			Realm realm,
			PreparedSingle prepared,
			String normalizedEmail,
			String rawToken,
			UUID inviterUserId,
			String safeInviterName,
			String ipAddress,
			String userAgent,
			boolean recordAudit,
			Instant now
	) {
		// Deliver email outside the DB transaction so SMTP/HTTP I/O never holds a HikariCP connection.
		try {
			this.emailDispatcher.sendInvitationEmail(
					realm,
					prepared.org(),
					normalizedEmail,
					prepared.validatedClientId(),
					safeInviterName,
					prepared.roleNames(),
					rawToken,
					prepared.ttlSeconds()
			);
		}
		catch (RuntimeException ex) {
			this.writeTx.executeWithoutResult(
					status -> this.repository.deleteByRealmIdAndId(realm.id(), prepared.saved().id()));
			throw ex;
		}

		if (recordAudit) {
			String auditDetails = formatAuditDetails(prepared.org(), normalizedEmail);
			this.writeTx.executeWithoutResult(status -> this.auditLogService.record(
					realm.id(),
					inviterUserId,
					safeInviterName,
					AuditAction.USER_INVITED,
					TARGET_TYPE,
					prepared.saved().id().toString(),
					ipAddress,
					userAgent,
					auditDetails
			));
		}

		UserInvitationView view = UserInvitationView.from(prepared.saved(), prepared.roleIds(), prepared.roleNames(), now);
		return new IssuedUserInvitation(view, rawToken);
	}

	private List<IssuedUserInvitation> deliverBatchOrRollback(
			Realm realm,
			PreparedBatch prepared,
			UUID inviterUserId,
			String safeInviterName,
			String ipAddress,
			String userAgent,
			Instant now
	) {
		List<IssuedUserInvitation> issued = new ArrayList<>(prepared.entries().size());
		for (int i = 0; i < prepared.entries().size(); i++) {
			PreparedBatchEntry entry = prepared.entries().get(i);
			UserInvitation saved = prepared.savedRows().get(i);
			String rawToken = prepared.rawTokens().get(i);
			try {
				this.emailDispatcher.sendInvitationEmail(
						realm,
						prepared.org(),
						entry.email(),
						prepared.validatedClientId(),
						safeInviterName,
						entry.roleNames(),
						rawToken,
						prepared.ttlSeconds()
				);
			}
			catch (RuntimeException ex) {
				this.writeTx.executeWithoutResult(status -> {
					for (UserInvitation row : prepared.savedRows()) {
						this.repository.deleteByRealmIdAndId(realm.id(), row.id());
					}
				});
				throw ex;
			}
			String auditDetails = formatAuditDetails(prepared.org(), entry.email());
			this.writeTx.executeWithoutResult(status -> this.auditLogService.record(
					realm.id(),
					inviterUserId,
					safeInviterName,
					AuditAction.USER_INVITED,
					TARGET_TYPE,
					saved.id().toString(),
					ipAddress,
					userAgent,
					auditDetails
			));
			issued.add(new IssuedUserInvitation(
					UserInvitationView.from(saved, entry.roleIds(), entry.roleNames(), now), rawToken));
		}
		return List.copyOf(issued);
	}

	private static String formatAuditDetails(@Nullable Organization org, String email) {
		return org != null ? "org=" + org.publicId() + " email=" + email : email;
	}

	private static void validateBatchRequests(List<InvitationRequest> requests) {
		if (requests == null || requests.isEmpty()) {
			throw new IllegalArgumentException("At least one invitation email is required");
		}
		if (requests.size() > UserInvitationService.MAX_BATCH_SIZE) {
			throw new IllegalArgumentException(
					"A maximum of " + UserInvitationService.MAX_BATCH_SIZE + " invitations can be sent at once");
		}
	}

	private String validateClientId(UUID realmId, String rawClientId) {
		if (rawClientId == null || rawClientId.isBlank()) {
			return null;
		}
		String trimmed = rawClientId.trim();
		OAuth2Client client = this.oauth2ClientService.findByClientId(realmId, trimmed)
				.orElseThrow(() -> new IllegalArgumentException("OAuth2 client not found in realm: " + trimmed));
		if (!client.enabled()) {
			throw new IllegalArgumentException("OAuth2 client is disabled: " + trimmed);
		}
		return client.clientId();
	}

	private String validateOrgClientId(UUID realmId, UUID orgId, String rawClientId) {
		if (rawClientId == null || rawClientId.isBlank()) {
			throw new IllegalArgumentException("OAuth2 clientId is required for organization invitations");
		}
		String trimmed = rawClientId.trim();
		OAuth2Client client = this.oauth2ClientService.findByClientId(realmId, trimmed)
				.orElseThrow(() -> new IllegalArgumentException("OAuth2 client not found in realm: " + trimmed));
		if (!client.enabled()) {
			throw new IllegalArgumentException("OAuth2 client is disabled: " + trimmed);
		}
		if (!requireOrganizationLookup(this.organizationLookup).isApplicationAllowed(realmId, orgId, client)) {
			throw new OrganizationValidationException("OAuth2 client is not allowed for this organization");
		}
		return client.clientId();
	}

	private String validateConnectionKey(UUID realmId, UUID orgId, String rawConnectionKey) {
		if (rawConnectionKey == null || rawConnectionKey.isBlank()) {
			return null;
		}
		String trimmed = rawConnectionKey.trim();
		if (!requireOrganizationLookup(this.organizationLookup).isConnectionEnabledForOrganization(realmId, orgId, trimmed)) {
			throw new OrganizationValidationException("Connection is not enabled for this organization: " + trimmed);
		}
		return trimmed;
	}

	private List<Role> resolveRoles(UUID realmId, Collection<UUID> roleIds) {
		if (roleIds == null || roleIds.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<UUID> uniqueIds = new LinkedHashSet<>();
		for (UUID roleId : roleIds) {
			if (roleId != null) {
				uniqueIds.add(roleId);
			}
		}
		List<Role> roles = new ArrayList<>(uniqueIds.size());
		for (UUID roleId : uniqueIds) {
			roles.add(this.roleService.getById(realmId, roleId));
		}
		return List.copyOf(roles);
	}

	private List<OrganizationRole> resolveOrgRoles(UUID realmId, UUID orgId, Collection<UUID> roleIds) {
		if (roleIds == null || roleIds.isEmpty()) {
			return List.of();
		}
		LinkedHashSet<UUID> uniqueIds = new LinkedHashSet<>();
		for (UUID roleId : roleIds) {
			if (roleId != null) {
				uniqueIds.add(roleId);
			}
		}
		if (uniqueIds.isEmpty()) {
			return List.of();
		}
		return requireOrganizationLookup(this.organizationLookup).validateOrgRolesInOrganization(realmId, orgId, uniqueIds);
	}

	private UUID resolveInviterUserIdInRealm(UUID realmId, UUID inviterUserId) {
		if (inviterUserId == null) {
			return null;
		}
		return this.userService.findById(realmId, inviterUserId)
				.map(User::id)
				.orElse(null);
	}

	private record PreparedSingle(
			@Nullable Organization org,
			UserInvitation saved,
			String validatedClientId,
			List<UUID> roleIds,
			List<String> roleNames,
			int ttlSeconds
	) {
	}

	private record PreparedBatchEntry(
			String email,
			@Nullable String connectionKey,
			List<UUID> roleIds,
			List<String> roleNames
	) {
	}

	private record PreparedBatch(
			@Nullable Organization org,
			String validatedClientId,
			int ttlSeconds,
			List<UserInvitation> savedRows,
			List<PreparedBatchEntry> entries,
			List<String> rawTokens
	) {
	}

}
