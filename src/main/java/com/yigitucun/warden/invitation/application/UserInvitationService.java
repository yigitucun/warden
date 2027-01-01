package com.yigitucun.warden.invitation.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.application.WaitlistInvitationPort;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.invitation.domain.UserInvitation;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import com.yigitucun.warden.invitation.infrastructure.UserInvitationRepository;
import com.yigitucun.warden.invitation.infrastructure.UserInvitationRepository.InvitationRoleRef;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.domain.Realm;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;

import static com.yigitucun.warden.invitation.application.InvitationSupport.MAX_INVITER_NAME_LENGTH;
import static com.yigitucun.warden.invitation.application.InvitationSupport.TARGET_TYPE;
import static com.yigitucun.warden.invitation.application.InvitationSupport.createWriteTx;
import static com.yigitucun.warden.invitation.application.InvitationSupport.generateRawToken;
import static com.yigitucun.warden.invitation.application.InvitationSupport.now;
import static com.yigitucun.warden.invitation.application.InvitationSupport.requireOrgId;
import static com.yigitucun.warden.invitation.application.InvitationSupport.requireOrganizationLookup;
import static com.yigitucun.warden.invitation.application.InvitationSupport.requireRealm;
import static com.yigitucun.warden.invitation.application.InvitationSupport.requireRealmId;
import static com.yigitucun.warden.invitation.application.InvitationSupport.trimToNull;
import com.yigitucun.warden.invitation.infrastructure.InvitationRuntimeHints;
import org.springframework.context.annotation.ImportRuntimeHints;

@ImportRuntimeHints(InvitationRuntimeHints.class)
@Service
public class UserInvitationService implements WaitlistInvitationPort {

	public static final int DEFAULT_TTL_SECONDS = InvitationSupport.DEFAULT_TTL_SECONDS;
	public static final long RESEND_COOLDOWN_SECONDS = 60L;
	public static final int MAX_BATCH_SIZE = 5;
	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int MAX_PAGE_SIZE = 100;

	private final UserInvitationRepository repository;
	private final InvitationSupport support;
	private final InvitationEmailDispatcher emailDispatcher;
	private final InvitationIssuanceService issuanceService;
	private final InvitationAcceptanceService acceptanceService;
	private final AuditLogService auditLogService;
	private final @Nullable OrganizationLookup organizationLookup;
	private final TransactionOperations writeTx;
	private final SecureRandom secureRandom;
	private final Clock clock;

	@Autowired
	public UserInvitationService(
			UserInvitationRepository repository,
			InvitationSupport support,
			InvitationEmailDispatcher emailDispatcher,
			InvitationIssuanceService issuanceService,
			InvitationAcceptanceService acceptanceService,
			AuditLogService auditLogService,
			@Nullable OrganizationLookup organizationLookup,
			@Nullable PlatformTransactionManager transactionManager
	) {
		this(
				repository,
				support,
				emailDispatcher,
				issuanceService,
				acceptanceService,
				auditLogService,
				organizationLookup,
				transactionManager,
				new SecureRandom(),
				Clock.systemUTC()
		);
	}

	UserInvitationService(
			UserInvitationRepository repository,
			InvitationSupport support,
			InvitationEmailDispatcher emailDispatcher,
			InvitationIssuanceService issuanceService,
			InvitationAcceptanceService acceptanceService,
			AuditLogService auditLogService,
			@Nullable OrganizationLookup organizationLookup,
			@Nullable PlatformTransactionManager transactionManager,
			SecureRandom secureRandom,
			Clock clock
	) {
		this.repository = repository;
		this.support = support;
		this.emailDispatcher = emailDispatcher;
		this.issuanceService = issuanceService;
		this.acceptanceService = acceptanceService;
		this.auditLogService = auditLogService;
		this.organizationLookup = organizationLookup;
		this.writeTx = createWriteTx(transactionManager);
		this.secureRandom = secureRandom;
		this.clock = clock;
	}

	// --- Email readiness ---

	@Override
	public boolean isEmailProviderEnabled(UUID realmId) {
		return this.emailDispatcher.isEmailProviderEnabled(realmId);
	}

	@Override
	public boolean isInvitationTemplateEnabled(UUID realmId) {
		return this.emailDispatcher.isInvitationTemplateEnabled(realmId);
	}

	@Override
	public boolean isEmailDeliveryReady(UUID realmId) {
		return this.emailDispatcher.isEmailDeliveryReady(realmId);
	}

	@Override
	public UUID issueInvitation(
			Realm realm,
			String email,
			Collection<UUID> roleIds,
			@Nullable String clientId,
			@Nullable UUID inviterUserId,
			@Nullable String inviterName,
			@Nullable String ipAddress,
			@Nullable String userAgent,
			boolean recordAudit
	) {
		return createInvitation(
				realm,
				email,
				roleIds,
				clientId,
				inviterUserId,
				inviterName,
				ipAddress,
				userAgent,
				recordAudit
		).invitation().id();
	}

	// --- Queries ---

	public InvitationPage findPageByRealm(UUID realmId, int page, int pageSize) {
		requireRealmId(realmId);
		long totalItems = this.repository.countByRealm(realmId);
		return paginate(realmId, page, pageSize, totalItems,
				(limit, offset) -> this.repository.findPageByRealm(realmId, limit, offset));
	}

	public InvitationPage findPageByOrganization(UUID realmId, UUID orgId, int page, int pageSize) {
		requireRealmId(realmId);
		requireOrgId(orgId);
		requireOrganizationLookup(this.organizationLookup).getById(realmId, orgId);
		long totalItems = this.repository.countByOrganization(realmId, orgId);
		return paginate(realmId, page, pageSize, totalItems,
				(limit, offset) -> this.repository.findPageByOrganization(realmId, orgId, limit, offset));
	}

	public UserInvitationView getById(UUID realmId, UUID invitationId) {
		requireRealmId(realmId);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		UserInvitation invitation = this.repository.findByRealmIdAndId(realmId, invitationId)
				.orElseThrow(() -> new UserInvitationNotFoundException("Invitation not found: " + invitationId));
		return this.support.toViews(realmId, List.of(invitation), now(this.clock)).getFirst();
	}

	public UserInvitationView getByOrganizationAndId(UUID realmId, UUID orgId, UUID invitationId) {
		requireRealmId(realmId);
		requireOrgId(orgId);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		requireOrganizationLookup(this.organizationLookup).getById(realmId, orgId);
		UserInvitation invitation = this.repository.findByRealmIdAndOrganizationIdAndId(realmId, orgId, invitationId)
				.orElseThrow(() -> new UserInvitationNotFoundException("Organization invitation not found: " + invitationId));
		return this.support.toViews(realmId, List.of(invitation), now(this.clock)).getFirst();
	}

	// --- Issuance (delegated to InvitationIssuanceService) ---

	public IssuedUserInvitation createInvitation(
			Realm realm,
			String email,
			Collection<UUID> roleIds,
			String clientId,
			UUID inviterUserId,
			String inviterName,
			String ipAddress,
			String userAgent
	) {
		return createInvitation(realm, email, roleIds, clientId, inviterUserId, inviterName, ipAddress, userAgent, true);
	}

	public IssuedUserInvitation createInvitation(
			Realm realm,
			String email,
			Collection<UUID> roleIds,
			String clientId,
			UUID inviterUserId,
			String inviterName,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		return this.issuanceService.createInvitation(
				realm, email, roleIds, clientId, inviterUserId, inviterName, ipAddress, userAgent,
				recordAudit, this.secureRandom, this.clock);
	}

	public List<IssuedUserInvitation> createInvitationsBatch(
			Realm realm,
			List<InvitationRequest> requests,
			String clientId,
			UUID inviterUserId,
			String inviterName,
			String ipAddress,
			String userAgent
	) {
		return this.issuanceService.createInvitationsBatch(
				realm, requests, clientId, inviterUserId, inviterName, ipAddress, userAgent,
				this.secureRandom, this.clock);
	}

	public IssuedUserInvitation createOrgInvitation(
			Realm realm,
			UUID orgId,
			String email,
			Collection<UUID> orgRoleIds,
			String clientId,
			String connectionKey,
			UUID inviterUserId,
			String inviterName,
			String ipAddress,
			String userAgent
	) {
		return createOrgInvitation(
				realm, orgId, email, orgRoleIds, clientId, connectionKey, inviterUserId, inviterName, ipAddress, userAgent, true);
	}

	public IssuedUserInvitation createOrgInvitation(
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
			boolean recordAudit
	) {
		return this.issuanceService.createOrgInvitation(
				realm, orgId, email, orgRoleIds, clientId, connectionKey, inviterUserId, inviterName,
				ipAddress, userAgent, recordAudit, this.secureRandom, this.clock);
	}

	public List<IssuedUserInvitation> createOrgInvitationsBatch(
			Realm realm,
			UUID orgId,
			List<InvitationRequest> requests,
			String clientId,
			String connectionKey,
			UUID inviterUserId,
			String inviterName,
			String ipAddress,
			String userAgent
	) {
		return this.issuanceService.createOrgInvitationsBatch(
				realm, orgId, requests, clientId, connectionKey, inviterUserId, inviterName,
				ipAddress, userAgent, this.secureRandom, this.clock);
	}

	// --- Resend (Realm & Organization unified) ---

	public IssuedUserInvitation resendInvitation(
			Realm realm,
			UUID invitationId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent
	) {
		return resendInvitation(realm, invitationId, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	public IssuedUserInvitation resendInvitation(
			Realm realm,
			UUID invitationId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		return resendInternal(realm, null, invitationId, actorUserId, actorUsername, ipAddress, userAgent, recordAudit);
	}

	public IssuedUserInvitation resendOrgInvitation(
			Realm realm,
			UUID orgId,
			UUID invitationId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent
	) {
		return resendOrgInvitation(realm, orgId, invitationId, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	public IssuedUserInvitation resendOrgInvitation(
			Realm realm,
			UUID orgId,
			UUID invitationId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		requireOrgId(orgId);
		return resendInternal(realm, orgId, invitationId, actorUserId, actorUsername, ipAddress, userAgent, recordAudit);
	}

	// --- Revoke (Realm & Organization unified) ---

	@Transactional
	public UserInvitationView revokeInvitation(
			Realm realm,
			UUID invitationId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent
	) {
		return revokeInvitation(realm, invitationId, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	@Transactional
	public UserInvitationView revokeInvitation(
			Realm realm,
			UUID invitationId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		return revokeInternal(realm, null, invitationId, actorUserId, actorUsername, ipAddress, userAgent, recordAudit);
	}

	@Transactional
	public UserInvitationView revokeOrgInvitation(
			Realm realm,
			UUID orgId,
			UUID invitationId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent
	) {
		return revokeOrgInvitation(realm, orgId, invitationId, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	@Transactional
	public UserInvitationView revokeOrgInvitation(
			Realm realm,
			UUID orgId,
			UUID invitationId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		requireOrgId(orgId);
		return revokeInternal(realm, orgId, invitationId, actorUserId, actorUsername, ipAddress, userAgent, recordAudit);
	}

	// --- Inspection & Acceptance (delegated to InvitationAcceptanceService) ---

	/**
	 * Read-only lookup for the public invitation acceptance page. Never mutates or consumes the token.
	 */
	public InvitationAcceptanceDetails inspectInvitation(Realm realm, String rawToken) {
		return inspectInvitation(realm, rawToken, null);
	}

	/**
	 * Read-only lookup for the public invitation acceptance page. For organization invitations whose
	 * target email already belongs to a realm user, returns {@code existingAccount = true} and exposes
	 * {@code authenticatedUsername} only when {@code authenticatedUserId} matches that exact user.
	 */
	public InvitationAcceptanceDetails inspectInvitation(
			Realm realm,
			String rawToken,
			UUID authenticatedUserId
	) {
		return this.acceptanceService.inspectInvitation(realm, rawToken, authenticatedUserId, this.clock);
	}

	public AcceptInvitationResult acceptInvitation(
			Realm realm,
			String rawToken,
			String username,
			String firstName,
			String lastName,
			String password,
			String ipAddress,
			String userAgent
	) {
		return this.acceptanceService.acceptInvitation(
				realm, rawToken, username, firstName, lastName, password, ipAddress, userAgent, this.clock);
	}

	/**
	 * Accepts an organization invitation for an existing realm user WITHOUT modifying their password
	 * or profile. Requires either an authenticated session matching the invited user in the same realm
	 * OR a valid password verified via {@link com.yigitucun.warden.credential.application.CredentialService#verifyPassword(UUID, UUID, String)}.
	 */
	public AcceptInvitationResult acceptOrgInvitationForExistingUser(
			Realm realm,
			String rawToken,
			UUID authenticatedUserId,
			String password,
			String ipAddress,
			String userAgent
	) {
		return acceptOrgInvitationForExistingUser(realm, rawToken, authenticatedUserId, password, ipAddress, userAgent, "");
	}

	public AcceptInvitationResult acceptOrgInvitationForExistingUser(
			Realm realm,
			String rawToken,
			UUID authenticatedUserId,
			String password,
			String ipAddress,
			String userAgent,
			String clientKey
	) {
		return this.acceptanceService.acceptOrgInvitationForExistingUser(
				realm, rawToken, authenticatedUserId, password, ipAddress, userAgent, clientKey, this.clock);
	}

	// --- Public Static Utilities ---

	public static String sha256Hex(String rawToken) {
		return InvitationSupport.sha256Hex(rawToken);
	}

	public static String suggestUsername(String email) {
		return InvitationSupport.suggestUsername(email);
	}

	// --- Consolidated Internal Helpers ---

	private InvitationPage paginate(
			UUID realmId,
			int page,
			int pageSize,
			long totalItems,
			PageLoader loader
	) {
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		if (totalItems == 0) {
			return new InvitationPage(List.of(), effectivePage, safeSize, 0L, 0);
		}
		List<UserInvitation> rows = loader.load(safeSize, effectivePage * safeSize);
		Instant now = now(this.clock);
		List<UserInvitationView> views = this.support.toViews(realmId, rows, now);
		return new InvitationPage(views, effectivePage, safeSize, totalItems, totalPages);
	}

	private IssuedUserInvitation resendInternal(
			Realm realm,
			@Nullable UUID orgId,
			UUID invitationId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		requireRealm(realm);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		Instant now = now(this.clock);
		String rawToken = generateRawToken(this.secureRandom);
		String newTokenHash = sha256Hex(rawToken);

		record PreparedResend(
				@Nullable Organization org,
				UserInvitation existing,
				Instant newExpiresAt,
				List<UUID> roleIds,
				List<String> roleNames,
				String effectiveInviterName,
				int ttlSeconds
		) {
		}

		PreparedResend prepared = this.writeTx.execute(status -> {
			Organization org = orgId != null
					? requireOrganizationLookup(this.organizationLookup).getById(realm.id(), orgId)
					: null;
			UserInvitation existing = findScopedInvitation(realm.id(), orgId, invitationId);
			if (existing.isAccepted()) {
				throw new UserInvitationConflictException("Accepted invitations cannot be resent");
			}
			if (existing.isRevoked()) {
				throw new UserInvitationConflictException("Revoked invitations cannot be resent");
			}
			enforceResendCooldown(existing, now);
			this.emailDispatcher.requireEmailDeliveryReady(realm.id());

			int ttlSeconds = this.emailDispatcher.resolveTtlSeconds(realm.id());
			Instant newExpiresAt = now.plusSeconds(ttlSeconds);
			boolean updated = orgId != null
					? this.repository.updateForResendInOrganization(realm.id(), orgId, invitationId, newTokenHash, newExpiresAt, now)
					: this.repository.updateForResend(realm.id(), invitationId, newTokenHash, newExpiresAt, now);
			if (!updated) {
				throw new UserInvitationConflictException("Invitation can no longer be resent");
			}
			List<InvitationRoleRef> roleRefs = findScopedRoles(realm.id(), orgId, invitationId);
			List<UUID> roleIds = roleRefs.stream().map(InvitationRoleRef::roleId).toList();
			List<String> roleNames = roleRefs.stream().map(InvitationRoleRef::roleName).toList();
			String effectiveInviterName = existing.inviterName() != null && !existing.inviterName().isBlank()
					? existing.inviterName()
					: trimToNull(actorUsername, MAX_INVITER_NAME_LENGTH);
			return new PreparedResend(org, existing, newExpiresAt, roleIds, roleNames, effectiveInviterName, ttlSeconds);
		});

		try {
			this.emailDispatcher.sendInvitationEmail(
					realm,
					prepared.org(),
					prepared.existing().email(),
					prepared.existing().clientId(),
					prepared.effectiveInviterName(),
					prepared.roleNames(),
					rawToken,
					prepared.ttlSeconds()
			);
		}
		catch (RuntimeException ex) {
			UserInvitation prev = prepared.existing();
			this.writeTx.executeWithoutResult(status -> this.repository.restoreResendState(
					realm.id(),
					prev.id(),
					prev.tokenHash(),
					prev.expiresAt(),
					prev.lastSentAt(),
					prev.updatedAt()
			));
			throw ex;
		}

		if (recordAudit) {
			String auditDetails = formatAuditDetails(prepared.org(), prepared.existing().email());
			this.writeTx.executeWithoutResult(status -> this.auditLogService.record(
					realm.id(),
					actorUserId,
					trimToNull(actorUsername, 128),
					AuditAction.USER_INVITATION_RESENT,
					TARGET_TYPE,
					prepared.existing().id().toString(),
					ipAddress,
					userAgent,
					auditDetails
			));
		}

		UserInvitation existing = prepared.existing();
		UserInvitation updated = new UserInvitation(
				existing.id(),
				existing.realmId(),
				existing.email(),
				newTokenHash,
				existing.clientId(),
				existing.inviterUserId(),
				existing.inviterName(),
				prepared.newExpiresAt(),
				null,
				null,
				now,
				existing.createdAt(),
				now,
				existing.organizationId(),
				existing.connectionKey()
		);
		return new IssuedUserInvitation(UserInvitationView.from(updated, prepared.roleIds(), prepared.roleNames(), now), rawToken);
	}

	private UserInvitationView revokeInternal(
			Realm realm,
			@Nullable UUID orgId,
			UUID invitationId,
			UUID actorUserId,
			String actorUsername,
			String ipAddress,
			String userAgent,
			boolean recordAudit
	) {
		requireRealm(realm);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		Organization org = orgId != null
				? requireOrganizationLookup(this.organizationLookup).getById(realm.id(), orgId)
				: null;
		UserInvitation existing = findScopedInvitation(realm.id(), orgId, invitationId);
		if (existing.isAccepted()) {
			throw new UserInvitationConflictException("Accepted invitations cannot be revoked");
		}
		if (existing.isRevoked()) {
			throw new UserInvitationConflictException("Invitation has already been revoked");
		}

		Instant now = now(this.clock);
		boolean revoked = orgId != null
				? this.repository.markRevokedInOrganization(realm.id(), orgId, invitationId, now)
				: this.repository.markRevoked(realm.id(), invitationId, now);
		if (!revoked) {
			throw new UserInvitationConflictException("Invitation can no longer be revoked");
		}

		if (recordAudit) {
			this.auditLogService.record(
					realm.id(),
					actorUserId,
					trimToNull(actorUsername, 128),
					AuditAction.USER_INVITATION_REVOKED,
					TARGET_TYPE,
					existing.id().toString(),
					ipAddress,
					userAgent,
					formatAuditDetails(org, existing.email())
			);
		}

		List<InvitationRoleRef> roleRefs = findScopedRoles(realm.id(), orgId, invitationId);
		List<UUID> roleIds = roleRefs.stream().map(InvitationRoleRef::roleId).toList();
		List<String> roleNames = roleRefs.stream().map(InvitationRoleRef::roleName).toList();

		UserInvitation updated = new UserInvitation(
				existing.id(),
				existing.realmId(),
				existing.email(),
				existing.tokenHash(),
				existing.clientId(),
				existing.inviterUserId(),
				existing.inviterName(),
				existing.expiresAt(),
				existing.acceptedAt(),
				now,
				existing.lastSentAt(),
				existing.createdAt(),
				now,
				existing.organizationId(),
				existing.connectionKey()
		);
		return UserInvitationView.from(updated, roleIds, roleNames, now);
	}

	private UserInvitation findScopedInvitation(UUID realmId, @Nullable UUID orgId, UUID invitationId) {
		if (orgId != null) {
			return this.repository.findByRealmIdAndOrganizationIdAndId(realmId, orgId, invitationId)
					.orElseThrow(() -> new UserInvitationNotFoundException("Organization invitation not found: " + invitationId));
		}
		return this.repository.findByRealmIdAndId(realmId, invitationId)
				.filter(inv -> !inv.isOrganizationInvitation())
				.orElseThrow(() -> new UserInvitationNotFoundException("Invitation not found: " + invitationId));
	}

	private List<InvitationRoleRef> findScopedRoles(UUID realmId, @Nullable UUID orgId, UUID invitationId) {
		if (orgId != null) {
			return this.repository.findOrgRolesByInvitationIds(realmId, List.of(invitationId))
					.getOrDefault(invitationId, List.of());
		}
		return this.repository.findRolesByInvitationIds(realmId, List.of(invitationId))
				.getOrDefault(invitationId, List.of());
	}

	private static String formatAuditDetails(@Nullable Organization org, String email) {
		return org != null ? "org=" + org.publicId() + " email=" + email : email;
	}

	private void enforceResendCooldown(UserInvitation existing, Instant now) {
		Instant cooldownUntil = existing.lastSentAt().plusSeconds(RESEND_COOLDOWN_SECONDS);
		if (cooldownUntil.isAfter(now)) {
			long waitMillis = Duration.between(now, cooldownUntil).toMillis();
			long retryAfterSeconds = Math.max(1L, (waitMillis + 999L) / 1000L);
			throw new InvitationResendCooldownException(
					"Please wait " + retryAfterSeconds + " seconds before resending this invitation",
					retryAfterSeconds
			);
		}
	}

	@FunctionalInterface
	private interface PageLoader {
		List<UserInvitation> load(int limit, int offset);
	}

}
