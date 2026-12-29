package com.yigitucun.warden.invitation.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.application.SignupAccessDecision;
import com.yigitucun.warden.accesscontrol.application.SignupBlockedException;
import com.yigitucun.warden.attackprotection.application.AttackProtectionPolicyService;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.invitation.domain.UserInvitation;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import com.yigitucun.warden.invitation.infrastructure.UserInvitationRepository;
import com.yigitucun.warden.invitation.infrastructure.UserInvitationRepository.InvitationRoleRef;
import com.yigitucun.warden.organization.application.OrganizationAccessDeniedException;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.application.SafeRedirectValidator;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenPublicUrl;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class UserInvitationService {

	public static final int DEFAULT_TTL_SECONDS = 604_800;
	public static final long RESEND_COOLDOWN_SECONDS = 60L;
	public static final int MAX_BATCH_SIZE = 5;
	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int MAX_PAGE_SIZE = 100;
	private static final int RAW_TOKEN_BYTES = 32;
	private static final int MAX_INVITER_NAME_LENGTH = 255;
	private static final int MAX_USERNAME_LENGTH = 64;
	private static final String TARGET_TYPE = "USER_INVITATION";

	private final UserInvitationRepository repository;
	private final UserService userService;
	private final CredentialService credentialService;
	private final RoleService roleService;
	private final OAuth2ClientService oauth2ClientService;
	private final RealmSmtpService realmSmtpService;
	private final EmailTemplateService emailTemplateService;
	private final AuditLogService auditLogService;
	private final WardenPublicUrl publicUrl;
	private final OrganizationLookup organizationLookup;
	private final @Nullable AttackProtectionPolicyService attackProtectionPolicyService;
	private final @Nullable AccessRuleService accessRuleService;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final SecureRandom secureRandom;
	private final Clock clock;

	@Autowired
	public UserInvitationService(
			UserInvitationRepository repository,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			OAuth2ClientService oauth2ClientService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			WardenPublicUrl publicUrl,
			OrganizationLookup organizationLookup,
			@Nullable AttackProtectionPolicyService attackProtectionPolicyService,
			@Nullable AccessRuleService accessRuleService,
			PlatformTransactionManager transactionManager
	) {
		this(
				repository,
				userService,
				credentialService,
				roleService,
				oauth2ClientService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				publicUrl,
				organizationLookup,
				attackProtectionPolicyService,
				accessRuleService,
				transactionManager,
				new SecureRandom(),
				Clock.systemUTC()
		);
	}

	public UserInvitationService(
			UserInvitationRepository repository,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			OAuth2ClientService oauth2ClientService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			WardenPublicUrl publicUrl,
			OrganizationLookup organizationLookup,
			@Nullable AttackProtectionPolicyService attackProtectionPolicyService,
			PlatformTransactionManager transactionManager
	) {
		this(
				repository,
				userService,
				credentialService,
				roleService,
				oauth2ClientService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				publicUrl,
				organizationLookup,
				attackProtectionPolicyService,
				null,
				transactionManager,
				new SecureRandom(),
				Clock.systemUTC()
		);
	}

	public UserInvitationService(
			UserInvitationRepository repository,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			OAuth2ClientService oauth2ClientService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			WardenPublicUrl publicUrl,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(
				repository,
				userService,
				credentialService,
				roleService,
				oauth2ClientService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				publicUrl,
				null,
				null,
				null,
				secureRandom,
				clock
		);
	}

	public UserInvitationService(
			UserInvitationRepository repository,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			OAuth2ClientService oauth2ClientService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			WardenPublicUrl publicUrl,
			OrganizationLookup organizationLookup,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(
				repository,
				userService,
				credentialService,
				roleService,
				oauth2ClientService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				publicUrl,
				organizationLookup,
				null,
				null,
				secureRandom,
				clock
		);
	}

	public UserInvitationService(
			UserInvitationRepository repository,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			OAuth2ClientService oauth2ClientService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			WardenPublicUrl publicUrl,
			OrganizationLookup organizationLookup,
			@Nullable AttackProtectionPolicyService attackProtectionPolicyService,
			@Nullable PlatformTransactionManager transactionManager,
			SecureRandom secureRandom,
			Clock clock
	) {
		this(
				repository,
				userService,
				credentialService,
				roleService,
				oauth2ClientService,
				realmSmtpService,
				emailTemplateService,
				auditLogService,
				publicUrl,
				organizationLookup,
				attackProtectionPolicyService,
				null,
				transactionManager,
				secureRandom,
				clock
		);
	}

	public UserInvitationService(
			UserInvitationRepository repository,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			OAuth2ClientService oauth2ClientService,
			RealmSmtpService realmSmtpService,
			EmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			WardenPublicUrl publicUrl,
			OrganizationLookup organizationLookup,
			@Nullable AttackProtectionPolicyService attackProtectionPolicyService,
			@Nullable AccessRuleService accessRuleService,
			@Nullable PlatformTransactionManager transactionManager,
			SecureRandom secureRandom,
			Clock clock
	) {
		this.repository = repository;
		this.userService = userService;
		this.credentialService = credentialService;
		this.roleService = roleService;
		this.oauth2ClientService = oauth2ClientService;
		this.realmSmtpService = realmSmtpService;
		this.emailTemplateService = emailTemplateService;
		this.auditLogService = auditLogService;
		this.publicUrl = publicUrl;
		this.organizationLookup = organizationLookup;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.accessRuleService = accessRuleService;
		if (transactionManager != null) {
			TransactionTemplate readTemplate = new TransactionTemplate(transactionManager);
			readTemplate.setReadOnly(true);
			this.readTx = readTemplate;
			this.writeTx = new TransactionTemplate(transactionManager);
		}
		else {
			this.readTx = TransactionOperations.withoutTransaction();
			this.writeTx = TransactionOperations.withoutTransaction();
		}
		this.secureRandom = secureRandom;
		this.clock = clock;
	}

	public boolean isEmailProviderEnabled(UUID realmId) {
		requireRealmId(realmId);
		return this.realmSmtpService.getOrDefaults(realmId).enabled();
	}

	public boolean isInvitationTemplateEnabled(UUID realmId) {
		requireRealmId(realmId);
		return this.emailTemplateService.getOrDefault(realmId, EmailTemplateKey.USER_INVITATION).enabled();
	}

	public boolean isEmailDeliveryReady(UUID realmId) {
		return isEmailProviderEnabled(realmId) && isInvitationTemplateEnabled(realmId);
	}

	public InvitationPage findPageByRealm(UUID realmId, int page, int pageSize) {
		requireRealmId(realmId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		long totalItems = this.repository.countByRealm(realmId);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		if (totalItems == 0) {
			return new InvitationPage(List.of(), effectivePage, safeSize, 0L, 0);
		}
		List<UserInvitation> rows = this.repository.findPageByRealm(realmId, safeSize, effectivePage * safeSize);
		Instant now = now();
		List<UserInvitationView> views = toViews(realmId, rows, now);
		return new InvitationPage(views, effectivePage, safeSize, totalItems, totalPages);
	}

	public InvitationPage findPageByOrganization(UUID realmId, UUID orgId, int page, int pageSize) {
		requireRealmId(realmId);
		requireOrgId(orgId);
		requireOrganizationLookup().getById(realmId, orgId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		long totalItems = this.repository.countByOrganization(realmId, orgId);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		if (totalItems == 0) {
			return new InvitationPage(List.of(), effectivePage, safeSize, 0L, 0);
		}
		List<UserInvitation> rows = this.repository.findPageByOrganization(realmId, orgId, safeSize, effectivePage * safeSize);
		Instant now = now();
		List<UserInvitationView> views = toViews(realmId, rows, now);
		return new InvitationPage(views, effectivePage, safeSize, totalItems, totalPages);
	}

	public UserInvitationView getById(UUID realmId, UUID invitationId) {
		requireRealmId(realmId);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		UserInvitation invitation = this.repository.findByRealmIdAndId(realmId, invitationId)
				.orElseThrow(() -> new UserInvitationNotFoundException("Invitation not found: " + invitationId));
		return toViews(realmId, List.of(invitation), now()).getFirst();
	}

	public UserInvitationView getByOrganizationAndId(UUID realmId, UUID orgId, UUID invitationId) {
		requireRealmId(realmId);
		requireOrgId(orgId);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		requireOrganizationLookup().getById(realmId, orgId);
		UserInvitation invitation = this.repository.findByRealmIdAndOrganizationIdAndId(realmId, orgId, invitationId)
				.orElseThrow(() -> new UserInvitationNotFoundException("Organization invitation not found: " + invitationId));
		return toViews(realmId, List.of(invitation), now()).getFirst();
	}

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
		requireRealm(realm);
		String normalizedEmail = normalizeAndValidateEmail(email);
		Instant now = now();
		String safeInviterName = trimToNull(inviterName, MAX_INVITER_NAME_LENGTH);
		String rawToken = generateRawToken();
		String tokenHash = sha256Hex(rawToken);

		record PreparedInvitation(
				UserInvitation saved,
				String validatedClientId,
				List<UUID> roleIds,
				List<String> roleNames,
				int ttlSeconds
		) {
		}

		PreparedInvitation prepared = this.writeTx.execute(status -> {
			requireEmailDeliveryReady(realm.id());
			String validatedClientId = validateClientId(realm.id(), clientId);
			List<Role> validatedRoles = resolveRoles(realm.id(), roleIds);
			if (this.userService.findByEmail(realm.id(), normalizedEmail).isPresent()) {
				throw new UserInvitationConflictException("A user with this email address already exists in the realm");
			}
			if (this.repository.existsActivePendingByRealmIdAndEmail(realm.id(), normalizedEmail, now)) {
				throw new UserInvitationConflictException("An active invitation already exists for this email address");
			}
			int ttlSeconds = resolveTtlSeconds(realm.id());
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
			return new PreparedInvitation(saved, validatedClientId, validatedRoleIds, validatedRoleNames, ttlSeconds);
		});

		// Deliver email outside the DB transaction so SMTP/HTTP I/O never holds a HikariCP connection.
		try {
			sendInvitationEmail(
					realm,
					null,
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
			this.writeTx.executeWithoutResult(status -> this.auditLogService.record(
					realm.id(),
					inviterUserId,
					safeInviterName,
					AuditAction.USER_INVITED,
					TARGET_TYPE,
					prepared.saved().id().toString(),
					ipAddress,
					userAgent,
					normalizedEmail
			));
		}

		UserInvitationView view = UserInvitationView.from(prepared.saved(), prepared.roleIds(), prepared.roleNames(), now);
		return new IssuedUserInvitation(view, rawToken);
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
		requireRealm(realm);
		if (requests == null || requests.isEmpty()) {
			throw new IllegalArgumentException("At least one invitation email is required");
		}
		if (requests.size() > MAX_BATCH_SIZE) {
			throw new IllegalArgumentException("A maximum of " + MAX_BATCH_SIZE + " invitations can be sent at once");
		}
		Instant now = now();
		String safeInviterName = trimToNull(inviterName, MAX_INVITER_NAME_LENGTH);

		record PreparedBatch(
				String validatedClientId,
				int ttlSeconds,
				List<UserInvitation> savedRows,
				List<NormalizedBatchItem> items,
				List<String> rawTokens
		) {
		}

		PreparedBatch prepared = this.writeTx.execute(status -> {
			requireEmailDeliveryReady(realm.id());
			String validatedClientId = validateClientId(realm.id(), clientId);
			Set<String> seenEmails = new LinkedHashSet<>();
			List<NormalizedBatchItem> normalizedItems = new ArrayList<>(requests.size());
			for (InvitationRequest request : requests) {
				if (request == null) {
					throw new IllegalArgumentException("Invitation entry must not be null");
				}
				String normalizedEmail = normalizeAndValidateEmail(request.email());
				if (!seenEmails.add(normalizedEmail)) {
					throw new UserInvitationConflictException("Duplicate email address in invitation batch: " + normalizedEmail);
				}
				List<Role> roles = resolveRoles(realm.id(), request.roleIds());
				normalizedItems.add(new NormalizedBatchItem(normalizedEmail, roles));
			}
			for (NormalizedBatchItem item : normalizedItems) {
				if (this.userService.findByEmail(realm.id(), item.email()).isPresent()) {
					throw new UserInvitationConflictException("A user with email " + item.email() + " already exists in the realm");
				}
				if (this.repository.existsActivePendingByRealmIdAndEmail(realm.id(), item.email(), now)) {
					throw new UserInvitationConflictException("An active invitation already exists for " + item.email());
				}
			}
			int ttlSeconds = resolveTtlSeconds(realm.id());
			UUID validInviterUserId = resolveInviterUserIdInRealm(realm.id(), inviterUserId);
			List<UserInvitation> savedRows = new ArrayList<>(normalizedItems.size());
			List<String> rawTokens = new ArrayList<>(normalizedItems.size());
			for (NormalizedBatchItem item : normalizedItems) {
				String rawToken = generateRawToken();
				String tokenHash = sha256Hex(rawToken);
				Instant expiresAt = now.plusSeconds(ttlSeconds);
				List<UUID> roleIds = item.roles().stream().map(Role::id).toList();
				UserInvitation saved = this.repository.insert(
						UserInvitation.create(
								realm.id(),
								item.email(),
								tokenHash,
								validatedClientId,
								validInviterUserId,
								safeInviterName,
								expiresAt,
								now
						),
						roleIds
				);
				savedRows.add(saved);
				rawTokens.add(rawToken);
			}
			return new PreparedBatch(validatedClientId, ttlSeconds, savedRows, normalizedItems, rawTokens);
		});

		List<IssuedUserInvitation> issued = new ArrayList<>(prepared.items().size());
		for (int i = 0; i < prepared.items().size(); i++) {
			NormalizedBatchItem item = prepared.items().get(i);
			UserInvitation saved = prepared.savedRows().get(i);
			String rawToken = prepared.rawTokens().get(i);
			List<UUID> roleIds = item.roles().stream().map(Role::id).toList();
			List<String> roleNames = item.roles().stream().map(Role::name).toList();
			try {
				sendInvitationEmail(
						realm,
						null,
						item.email(),
						prepared.validatedClientId(),
						safeInviterName,
						roleNames,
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
			this.writeTx.executeWithoutResult(status -> this.auditLogService.record(
					realm.id(),
					inviterUserId,
					safeInviterName,
					AuditAction.USER_INVITED,
					TARGET_TYPE,
					saved.id().toString(),
					ipAddress,
					userAgent,
					item.email()
			));
			issued.add(new IssuedUserInvitation(UserInvitationView.from(saved, roleIds, roleNames, now), rawToken));
		}

		return List.copyOf(issued);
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
		requireRealm(realm);
		requireOrgId(orgId);
		String normalizedEmail = normalizeAndValidateEmail(email);
		Instant now = now();
		String safeInviterName = trimToNull(inviterName, MAX_INVITER_NAME_LENGTH);
		String rawToken = generateRawToken();
		String tokenHash = sha256Hex(rawToken);

		record PreparedOrgInvitation(
				Organization org,
				UserInvitation saved,
				String validatedClientId,
				List<UUID> roleIds,
				List<String> roleNames,
				int ttlSeconds
		) {
		}

		PreparedOrgInvitation prepared = this.writeTx.execute(status -> {
			OrganizationLookup orgLookup = requireOrganizationLookup();
			Organization org = orgLookup.getById(realm.id(), orgId);
			requireEmailDeliveryReady(realm.id());
			String validatedClientId = validateOrgClientId(realm.id(), orgId, clientId);
			String validatedConnectionKey = validateConnectionKey(realm.id(), orgId, connectionKey);
			List<OrganizationRole> validatedRoles = resolveOrgRoles(realm.id(), orgId, orgRoleIds);
			if (this.repository.existsActivePendingByOrganizationAndEmail(realm.id(), orgId, normalizedEmail, now)) {
				throw new UserInvitationConflictException("An active invitation already exists for this email address in this organization");
			}
			int ttlSeconds = resolveTtlSeconds(realm.id());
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
			return new PreparedOrgInvitation(org, saved, validatedClientId, roleIds, roleNames, ttlSeconds);
		});

		try {
			sendInvitationEmail(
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
			this.writeTx.executeWithoutResult(status -> this.auditLogService.record(
					realm.id(),
					inviterUserId,
					safeInviterName,
					AuditAction.USER_INVITED,
					TARGET_TYPE,
					prepared.saved().id().toString(),
					ipAddress,
					userAgent,
					"org=" + prepared.org().publicId() + " email=" + normalizedEmail
			));
		}

		return new IssuedUserInvitation(UserInvitationView.from(prepared.saved(), prepared.roleIds(), prepared.roleNames(), now), rawToken);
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
		requireRealm(realm);
		requireOrgId(orgId);
		if (requests == null || requests.isEmpty()) {
			throw new IllegalArgumentException("At least one invitation email is required");
		}
		if (requests.size() > MAX_BATCH_SIZE) {
			throw new IllegalArgumentException("A maximum of " + MAX_BATCH_SIZE + " invitations can be sent at once");
		}
		Instant now = now();
		String safeInviterName = trimToNull(inviterName, MAX_INVITER_NAME_LENGTH);

		record PreparedOrgBatch(
				Organization org,
				String validatedClientId,
				int ttlSeconds,
				List<UserInvitation> savedRows,
				List<NormalizedOrgBatchItem> items,
				List<String> rawTokens
		) {
		}

		PreparedOrgBatch prepared = this.writeTx.execute(status -> {
			OrganizationLookup orgLookup = requireOrganizationLookup();
			Organization org = orgLookup.getById(realm.id(), orgId);
			requireEmailDeliveryReady(realm.id());
			String validatedClientId = validateOrgClientId(realm.id(), orgId, clientId);
			String defaultConnectionKey = validateConnectionKey(realm.id(), orgId, connectionKey);

			Set<String> seenEmails = new LinkedHashSet<>();
			List<NormalizedOrgBatchItem> normalizedItems = new ArrayList<>(requests.size());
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
				normalizedItems.add(new NormalizedOrgBatchItem(normalizedEmail, itemConnectionKey, roles));
			}

			for (NormalizedOrgBatchItem item : normalizedItems) {
				if (this.repository.existsActivePendingByOrganizationAndEmail(realm.id(), orgId, item.email(), now)) {
					throw new UserInvitationConflictException(
							"An active invitation already exists for " + item.email() + " in this organization");
				}
			}

			int ttlSeconds = resolveTtlSeconds(realm.id());
			UUID validInviterUserId = resolveInviterUserIdInRealm(realm.id(), inviterUserId);
			List<UserInvitation> savedRows = new ArrayList<>(normalizedItems.size());
			List<String> rawTokens = new ArrayList<>(normalizedItems.size());
			for (NormalizedOrgBatchItem item : normalizedItems) {
				String rawToken = generateRawToken();
				String tokenHash = sha256Hex(rawToken);
				Instant expiresAt = now.plusSeconds(ttlSeconds);
				List<UUID> roleIds = item.roles().stream().map(OrganizationRole::id).toList();
				UserInvitation saved = this.repository.insertForOrganization(
						UserInvitation.createForOrganization(
								realm.id(),
								orgId,
								item.email(),
								tokenHash,
								validatedClientId,
								item.connectionKey(),
								validInviterUserId,
								safeInviterName,
								expiresAt,
								now
						),
						roleIds
				);
				savedRows.add(saved);
				rawTokens.add(rawToken);
			}
			return new PreparedOrgBatch(org, validatedClientId, ttlSeconds, savedRows, normalizedItems, rawTokens);
		});

		List<IssuedUserInvitation> issued = new ArrayList<>(prepared.items().size());
		for (int i = 0; i < prepared.items().size(); i++) {
			NormalizedOrgBatchItem item = prepared.items().get(i);
			UserInvitation saved = prepared.savedRows().get(i);
			String rawToken = prepared.rawTokens().get(i);
			List<UUID> roleIds = item.roles().stream().map(OrganizationRole::id).toList();
			List<String> roleNames = item.roles().stream().map(OrganizationRole::name).toList();
			try {
				sendInvitationEmail(
						realm,
						prepared.org(),
						item.email(),
						prepared.validatedClientId(),
						safeInviterName,
						roleNames,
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
			this.writeTx.executeWithoutResult(status -> this.auditLogService.record(
					realm.id(),
					inviterUserId,
					safeInviterName,
					AuditAction.USER_INVITED,
					TARGET_TYPE,
					saved.id().toString(),
					ipAddress,
					userAgent,
					"org=" + prepared.org().publicId() + " email=" + item.email()
			));
			issued.add(new IssuedUserInvitation(UserInvitationView.from(saved, roleIds, roleNames, now), rawToken));
		}

		return List.copyOf(issued);
	}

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
		requireRealm(realm);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		Instant now = now();
		String rawToken = generateRawToken();
		String newTokenHash = sha256Hex(rawToken);

		record PreparedResend(
				UserInvitation existing,
				Instant newExpiresAt,
				List<UUID> roleIds,
				List<String> roleNames,
				String effectiveInviterName,
				int ttlSeconds
		) {
		}

		PreparedResend prepared = this.writeTx.execute(status -> {
			UserInvitation existing = this.repository.findByRealmIdAndId(realm.id(), invitationId)
					.filter(inv -> !inv.isOrganizationInvitation())
					.orElseThrow(() -> new UserInvitationNotFoundException("Invitation not found: " + invitationId));
			if (existing.isAccepted()) {
				throw new UserInvitationConflictException("Accepted invitations cannot be resent");
			}
			if (existing.isRevoked()) {
				throw new UserInvitationConflictException("Revoked invitations cannot be resent");
			}
			enforceResendCooldown(existing, now);
			requireEmailDeliveryReady(realm.id());

			int ttlSeconds = resolveTtlSeconds(realm.id());
			Instant newExpiresAt = now.plusSeconds(ttlSeconds);
			if (!this.repository.updateForResend(realm.id(), invitationId, newTokenHash, newExpiresAt, now)) {
				throw new UserInvitationConflictException("Invitation can no longer be resent");
			}
			List<InvitationRoleRef> roleRefs = this.repository
					.findRolesByInvitationIds(realm.id(), List.of(invitationId))
					.getOrDefault(invitationId, List.of());
			List<UUID> roleIds = roleRefs.stream().map(InvitationRoleRef::roleId).toList();
			List<String> roleNames = roleRefs.stream().map(InvitationRoleRef::roleName).toList();
			String effectiveInviterName = existing.inviterName() != null && !existing.inviterName().isBlank()
					? existing.inviterName()
					: trimToNull(actorUsername, MAX_INVITER_NAME_LENGTH);
			return new PreparedResend(existing, newExpiresAt, roleIds, roleNames, effectiveInviterName, ttlSeconds);
		});

		try {
			sendInvitationEmail(
					realm,
					null,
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
			this.writeTx.executeWithoutResult(status -> this.auditLogService.record(
					realm.id(),
					actorUserId,
					trimToNull(actorUsername, 128),
					AuditAction.USER_INVITATION_RESENT,
					TARGET_TYPE,
					prepared.existing().id().toString(),
					ipAddress,
					userAgent,
					prepared.existing().email()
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
				null,
				null
		);
		return new IssuedUserInvitation(UserInvitationView.from(updated, prepared.roleIds(), prepared.roleNames(), now), rawToken);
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
		requireRealm(realm);
		requireOrgId(orgId);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		Instant now = now();
		String rawToken = generateRawToken();
		String newTokenHash = sha256Hex(rawToken);

		record PreparedOrgResend(
				Organization org,
				UserInvitation existing,
				Instant newExpiresAt,
				List<UUID> roleIds,
				List<String> roleNames,
				String effectiveInviterName,
				int ttlSeconds
		) {
		}

		PreparedOrgResend prepared = this.writeTx.execute(status -> {
			Organization org = requireOrganizationLookup().getById(realm.id(), orgId);
			UserInvitation existing = this.repository.findByRealmIdAndOrganizationIdAndId(realm.id(), orgId, invitationId)
					.orElseThrow(() -> new UserInvitationNotFoundException("Organization invitation not found: " + invitationId));
			if (existing.isAccepted()) {
				throw new UserInvitationConflictException("Accepted invitations cannot be resent");
			}
			if (existing.isRevoked()) {
				throw new UserInvitationConflictException("Revoked invitations cannot be resent");
			}
			enforceResendCooldown(existing, now);
			requireEmailDeliveryReady(realm.id());

			int ttlSeconds = resolveTtlSeconds(realm.id());
			Instant newExpiresAt = now.plusSeconds(ttlSeconds);
			if (!this.repository.updateForResendInOrganization(realm.id(), orgId, invitationId, newTokenHash, newExpiresAt, now)) {
				throw new UserInvitationConflictException("Invitation can no longer be resent");
			}
			List<InvitationRoleRef> roleRefs = this.repository
					.findOrgRolesByInvitationIds(realm.id(), List.of(invitationId))
					.getOrDefault(invitationId, List.of());
			List<UUID> roleIds = roleRefs.stream().map(InvitationRoleRef::roleId).toList();
			List<String> roleNames = roleRefs.stream().map(InvitationRoleRef::roleName).toList();
			String effectiveInviterName = existing.inviterName() != null && !existing.inviterName().isBlank()
					? existing.inviterName()
					: trimToNull(actorUsername, MAX_INVITER_NAME_LENGTH);
			return new PreparedOrgResend(org, existing, newExpiresAt, roleIds, roleNames, effectiveInviterName, ttlSeconds);
		});

		try {
			sendInvitationEmail(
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
			this.writeTx.executeWithoutResult(status -> this.auditLogService.record(
					realm.id(),
					actorUserId,
					trimToNull(actorUsername, 128),
					AuditAction.USER_INVITATION_RESENT,
					TARGET_TYPE,
					prepared.existing().id().toString(),
					ipAddress,
					userAgent,
					"org=" + prepared.org().publicId() + " email=" + prepared.existing().email()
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
		requireRealm(realm);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		UserInvitation existing = this.repository.findByRealmIdAndId(realm.id(), invitationId)
				.filter(inv -> !inv.isOrganizationInvitation())
				.orElseThrow(() -> new UserInvitationNotFoundException("Invitation not found: " + invitationId));
		if (existing.isAccepted()) {
			throw new UserInvitationConflictException("Accepted invitations cannot be revoked");
		}
		if (existing.isRevoked()) {
			throw new UserInvitationConflictException("Invitation has already been revoked");
		}

		Instant now = now();
		if (!this.repository.markRevoked(realm.id(), invitationId, now)) {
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
					existing.email()
			);
		}

		List<InvitationRoleRef> roleRefs = this.repository
				.findRolesByInvitationIds(realm.id(), List.of(invitationId))
				.getOrDefault(invitationId, List.of());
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
				null,
				null
		);
		return UserInvitationView.from(updated, roleIds, roleNames, now);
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
		requireRealm(realm);
		requireOrgId(orgId);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		Organization org = requireOrganizationLookup().getById(realm.id(), orgId);
		UserInvitation existing = this.repository.findByRealmIdAndOrganizationIdAndId(realm.id(), orgId, invitationId)
				.orElseThrow(() -> new UserInvitationNotFoundException("Organization invitation not found: " + invitationId));
		if (existing.isAccepted()) {
			throw new UserInvitationConflictException("Accepted invitations cannot be revoked");
		}
		if (existing.isRevoked()) {
			throw new UserInvitationConflictException("Invitation has already been revoked");
		}

		Instant now = now();
		if (!this.repository.markRevokedInOrganization(realm.id(), orgId, invitationId, now)) {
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
					"org=" + org.publicId() + " email=" + existing.email()
			);
		}

		List<InvitationRoleRef> roleRefs = this.repository
				.findOrgRolesByInvitationIds(realm.id(), List.of(invitationId))
				.getOrDefault(invitationId, List.of());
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
		requireRealm(realm);
		String tokenHash = hashRawTokenOrThrow(rawToken);
		UserInvitation invitation = this.repository.findByRealmIdAndTokenHash(realm.id(), tokenHash)
				.orElseThrow(() -> new InvalidInvitationTokenException("Invitation link is invalid"));
		Instant now = now();
		validateUsableInvitation(invitation, now);

		User existingUser = this.userService.findByEmail(realm.id(), invitation.email()).orElse(null);
		if (!invitation.isOrganizationInvitation()) {
			if (existingUser != null) {
				throw new UserInvitationConflictException("An account with this email address already exists");
			}
			UserInvitationView view = toViews(realm.id(), List.of(invitation), now).getFirst();
			String clientName = resolveClientDisplayName(realm.id(), invitation.clientId());
			return new InvitationAcceptanceDetails(view, suggestUsername(invitation.email()), clientName);
		}

		Organization org = requireOrganizationLookup().getById(realm.id(), invitation.organizationId());
		UserInvitationView view = toViews(realm.id(), List.of(invitation), now).getFirst();
		String clientName = resolveClientDisplayName(realm.id(), invitation.clientId());
		boolean existingAccount = existingUser != null;
		String authenticatedUsername = (existingUser != null
				&& authenticatedUserId != null
				&& authenticatedUserId.equals(existingUser.id()))
				? existingUser.username()
				: null;

		return new InvitationAcceptanceDetails(
				view,
				suggestUsername(invitation.email()),
				clientName,
				org.publicId(),
				org.name(),
				org.displayName(),
				org.logoUrl(),
				existingAccount,
				authenticatedUsername
		);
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
		requireRealm(realm);
		String tokenHash = hashRawTokenOrThrow(rawToken);
		Instant now = now();

		UserInvitation invitation = this.readTx.execute(status -> {
			UserInvitation found = this.repository.findByRealmIdAndTokenHash(realm.id(), tokenHash)
					.orElseThrow(() -> new InvalidInvitationTokenException("Invitation link is invalid"));
			validateUsableInvitation(found, now);
			if (this.userService.findByEmail(realm.id(), found.email()).isPresent()) {
				throw new UserInvitationConflictException("An account with this email address already exists");
			}
			if (this.accessRuleService != null && this.accessRuleService.isBlocked(realm.id(), found.email())) {
				throw new SignupBlockedException(
						SignupAccessDecision.BLOCKED_IDENTIFIER,
						"This email address or domain is blocked in this realm"
				);
			}
			return found;
		});

		// Hash password outside the DB transaction so Argon2 never holds a HikariCP connection.
		String encodedPassword = this.credentialService.encodeValidatedPassword(realm.id(), password);

		record AcceptOutcome(User user, String orgPublicId) {
		}

		AcceptOutcome outcome = this.writeTx.execute(status -> {
			int updatedRows = this.repository.consumeAtomically(realm.id(), tokenHash, now);
			if (updatedRows != 1) {
				throw new InvalidInvitationTokenException("Invitation link is no longer valid");
			}

			User createdUser = this.userService.create(
					realm.id(),
					username,
					invitation.email(),
					firstName,
					lastName
			);
			createdUser = this.userService.setEmailVerified(realm.id(), createdUser.id(), true);
			this.credentialService.setEncodedPassword(realm.id(), createdUser.id(), encodedPassword);

			String auditDetails;
			String orgPublicId = null;
			if (invitation.isOrganizationInvitation()) {
				OrganizationLookup orgLookup = requireOrganizationLookup();
				Organization org = orgLookup.getById(realm.id(), invitation.organizationId());
				orgPublicId = org.publicId();
				List<InvitationRoleRef> orgRoleRefs = this.repository
						.findOrgRolesByInvitationIds(realm.id(), List.of(invitation.id()))
						.getOrDefault(invitation.id(), List.of());
				List<UUID> orgRoleIds = orgRoleRefs.stream().map(InvitationRoleRef::roleId).toList();
				orgLookup.ensureMemberWithOrgRoles(realm.id(), org.id(), createdUser.id(), orgRoleIds);
				auditDetails = "org=" + org.publicId() + " email=" + invitation.email();
			}
			else {
				List<InvitationRoleRef> roleRefs = this.repository
						.findRolesByInvitationIds(realm.id(), List.of(invitation.id()))
						.getOrDefault(invitation.id(), List.of());
				for (InvitationRoleRef roleRef : roleRefs) {
					this.roleService.assignRoleToUser(realm.id(), createdUser.id(), roleRef.roleId());
				}
				auditDetails = invitation.email();
			}

			this.auditLogService.record(
					realm.id(),
					createdUser.id(),
					createdUser.username(),
					AuditAction.USER_INVITATION_ACCEPTED,
					TARGET_TYPE,
					invitation.id().toString(),
					ipAddress,
					userAgent,
					auditDetails
			);
			return new AcceptOutcome(createdUser, orgPublicId);
		});

		String redirectUrl = resolvePostAcceptRedirect(realm, invitation.clientId(), outcome.orgPublicId());
		return new AcceptInvitationResult(outcome.user(), redirectUrl);
	}

	/**
	 * Accepts an organization invitation for an existing realm user WITHOUT modifying their password
	 * or profile. Requires either an authenticated session matching the invited user in the same realm
	 * OR a valid password verified via {@link CredentialService#verifyPassword(UUID, UUID, String)}.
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
		requireRealm(realm);
		String tokenHash = hashRawTokenOrThrow(rawToken);
		Instant now = now();

		record ExistingTarget(UserInvitation invitation, Organization org, User existingUser) {
		}

		ExistingTarget target = this.readTx.execute(status -> {
			UserInvitation invitation = this.repository.findByRealmIdAndTokenHash(realm.id(), tokenHash)
					.orElseThrow(() -> new InvalidInvitationTokenException("Invitation link is invalid"));
			validateUsableInvitation(invitation, now);
			if (!invitation.isOrganizationInvitation()) {
				throw new UserInvitationConflictException("Only organization invitations can be accepted by an existing account");
			}
			OrganizationLookup orgLookup = requireOrganizationLookup();
			Organization org = orgLookup.getById(realm.id(), invitation.organizationId());
			User existingUser = this.userService.findByEmail(realm.id(), invitation.email())
					.orElseThrow(() -> new InvalidInvitationTokenException("Invitation target account does not exist"));
			if (!existingUser.enabled()) {
				throw new OrganizationAccessDeniedException("Account is disabled");
			}
			boolean locked = this.attackProtectionPolicyService != null
					? this.attackProtectionPolicyService.isAccountLocked(realm.id(), existingUser)
					: existingUser.isLocked(now);
			if (locked) {
				throw new OrganizationAccessDeniedException("Account is temporarily locked");
			}
			return new ExistingTarget(invitation, org, existingUser);
		});

		boolean authenticatedMatch = authenticatedUserId != null && authenticatedUserId.equals(target.existingUser().id());
		if (!authenticatedMatch) {
			// Verify Argon2 password outside any DB transaction to avoid holding a HikariCP connection.
			boolean validPassword = password != null
					&& !password.isEmpty()
					&& this.credentialService.verifyPassword(realm.id(), target.existingUser().id(), password);
			if (!validPassword) {
				if (this.attackProtectionPolicyService != null) {
					this.attackProtectionPolicyService.recordLoginFailure(
							realm.id(),
							target.existingUser().username(),
							ipAddress,
							userAgent,
							true,
							clientKey
					);
				}
				throw new OrganizationAccessDeniedException("Invalid account credentials");
			}
		}

		this.writeTx.executeWithoutResult(status -> {
			// Only consume the invitation token AFTER identity proof succeeds.
			int updatedRows = this.repository.consumeAtomically(realm.id(), tokenHash, now);
			if (updatedRows != 1) {
				throw new InvalidInvitationTokenException("Invitation link is no longer valid");
			}
			if (!authenticatedMatch) {
				this.userService.resetFailedLoginAttempts(realm.id(), target.existingUser().id());
			}
			List<InvitationRoleRef> orgRoleRefs = this.repository
					.findOrgRolesByInvitationIds(realm.id(), List.of(target.invitation().id()))
					.getOrDefault(target.invitation().id(), List.of());
			List<UUID> orgRoleIds = orgRoleRefs.stream().map(InvitationRoleRef::roleId).toList();
			requireOrganizationLookup().ensureMemberWithOrgRoles(
					realm.id(), target.org().id(), target.existingUser().id(), orgRoleIds);

			this.auditLogService.record(
					realm.id(),
					target.existingUser().id(),
					target.existingUser().username(),
					AuditAction.USER_INVITATION_ACCEPTED,
					TARGET_TYPE,
					target.invitation().id().toString(),
					ipAddress,
					userAgent,
					"org=" + target.org().publicId() + " email=" + target.invitation().email() + " existing=true"
			);
		});

		String redirectUrl = resolvePostAcceptRedirect(realm, target.invitation().clientId(), target.org().publicId());
		return new AcceptInvitationResult(target.existingUser(), redirectUrl);
	}

	public static String sha256Hex(String rawToken) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(hash);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm not available", ex);
		}
	}

	public static String suggestUsername(String email) {
		if (email == null || email.isBlank()) {
			return "";
		}
		String trimmed = email.trim().toLowerCase(Locale.ROOT);
		int atIndex = trimmed.indexOf('@');
		String localPart = atIndex > 0 ? trimmed.substring(0, atIndex) : trimmed;
		int plusIndex = localPart.indexOf('+');
		if (plusIndex > 0) {
			localPart = localPart.substring(0, plusIndex);
		}
		String sanitized = localPart
				.replaceAll("[^a-z0-9._-]", ".")
				.replaceAll("[._-]{2,}", ".")
				.replaceAll("^[._-]+", "")
				.replaceAll("[._-]+$", "");
		if (sanitized.length() > MAX_USERNAME_LENGTH) {
			sanitized = sanitized.substring(0, MAX_USERNAME_LENGTH).replaceAll("[._-]+$", "");
		}
		return sanitized.isEmpty() ? "user" : sanitized;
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

	private void requireEmailDeliveryReady(UUID realmId) {
		if (!this.realmSmtpService.getOrDefaults(realmId).enabled()) {
			throw new EmailDeliveryException("Email provider is not enabled for this realm");
		}
		if (!this.emailTemplateService.getOrDefault(realmId, EmailTemplateKey.USER_INVITATION).enabled()) {
			throw new EmailDeliveryException("USER_INVITATION email template is disabled for this realm");
		}
	}

	private int resolveTtlSeconds(UUID realmId) {
		RealmEmailTemplate template = this.emailTemplateService.getOrDefault(realmId, EmailTemplateKey.USER_INVITATION);
		int configured = template != null ? template.effectiveUrlLifetimeSeconds() : DEFAULT_TTL_SECONDS;
		return configured > 0 ? configured : DEFAULT_TTL_SECONDS;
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
		if (!requireOrganizationLookup().isApplicationAllowed(realmId, orgId, client)) {
			throw new OrganizationValidationException("OAuth2 client is not allowed for this organization");
		}
		return client.clientId();
	}

	private String validateConnectionKey(UUID realmId, UUID orgId, String rawConnectionKey) {
		if (rawConnectionKey == null || rawConnectionKey.isBlank()) {
			return null;
		}
		String trimmed = rawConnectionKey.trim();
		if (!requireOrganizationLookup().isConnectionEnabledForOrganization(realmId, orgId, trimmed)) {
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
		return requireOrganizationLookup().validateOrgRolesInOrganization(realmId, orgId, uniqueIds);
	}

	private UUID resolveInviterUserIdInRealm(UUID realmId, UUID inviterUserId) {
		if (inviterUserId == null) {
			return null;
		}
		return this.userService.findById(realmId, inviterUserId)
				.map(User::id)
				.orElse(null);
	}

	private void sendInvitationEmail(
			Realm realm,
			Organization org,
			String email,
			String clientId,
			String inviterName,
			List<String> roleNames,
			String rawToken,
			int ttlSeconds
	) {
		String acceptUrl = this.publicUrl.baseUrl()
				+ "/realms/" + realm.name() + "/invitations/accept?token=" + rawToken;
		String effectiveInviter = (inviterName != null && !inviterName.isBlank())
				? inviterName
				: nonBlankOr(realm.displayName(), realm.name());
		String rolesDisplay = roleNames.isEmpty() ? "—" : String.join(", ", roleNames);
		String lifetimeMinutes = Integer.toString(Math.max(1, Math.round(ttlSeconds / 60.0f)));

		Map<String, String> extras = new LinkedHashMap<>();
		extras.put("url", acceptUrl);
		extras.put("url_lifetime_minutes", lifetimeMinutes);
		extras.put("inviter.name", effectiveInviter);
		extras.put("roles.name", rolesDisplay);
		if (org != null) {
			extras.put("organization.id", org.publicId());
			extras.put("organization.name", org.name());
			extras.put("organization.display_name", org.displayName());
			extras.put("organization.branding.logo_url", org.logoUrl() != null ? org.logoUrl() : "");
		}
		else {
			extras.put("organization.id", "");
			extras.put("organization.name", "");
			extras.put("organization.display_name", "");
			extras.put("organization.branding.logo_url", "");
		}

		EmailRecipient recipient = new EmailRecipient(email, suggestUsername(email), null, null);
		this.emailTemplateService.sendTransactionalEmailOrThrow(
				realm,
				EmailTemplateKey.USER_INVITATION,
				recipient,
				clientId,
				extras
		);
	}

	private List<UserInvitationView> toViews(UUID realmId, List<UserInvitation> rows, Instant now) {
		if (rows.isEmpty()) {
			return List.of();
		}
		List<UUID> realmInvitationIds = new ArrayList<>();
		List<UUID> orgInvitationIds = new ArrayList<>();
		for (UserInvitation row : rows) {
			if (row.isOrganizationInvitation()) {
				orgInvitationIds.add(row.id());
			}
			else {
				realmInvitationIds.add(row.id());
			}
		}

		Map<UUID, List<InvitationRoleRef>> realmRolesByInv = realmInvitationIds.isEmpty()
				? Map.of()
				: this.repository.findRolesByInvitationIds(realmId, realmInvitationIds);
		Map<UUID, List<InvitationRoleRef>> orgRolesByInv = orgInvitationIds.isEmpty()
				? Map.of()
				: this.repository.findOrgRolesByInvitationIds(realmId, orgInvitationIds);

		List<UserInvitationView> views = new ArrayList<>(rows.size());
		for (UserInvitation row : rows) {
			List<InvitationRoleRef> refs = row.isOrganizationInvitation()
					? orgRolesByInv.getOrDefault(row.id(), List.of())
					: realmRolesByInv.getOrDefault(row.id(), List.of());
			List<UUID> roleIds = refs.stream().map(InvitationRoleRef::roleId).toList();
			List<String> roleNames = refs.stream().map(InvitationRoleRef::roleName).toList();
			views.add(UserInvitationView.from(row, roleIds, roleNames, now));
		}
		return List.copyOf(views);
	}

	private String resolveClientDisplayName(UUID realmId, String clientId) {
		if (clientId == null || clientId.isBlank()) {
			return null;
		}
		return this.oauth2ClientService.findByClientId(realmId, clientId)
				.map(client -> nonBlankOr(client.clientName(), client.clientId()))
				.orElse(clientId);
	}

	private String resolvePostAcceptRedirect(Realm realm, String clientId, String orgPublicId) {
		String fallback = "/realms/" + realm.name() + "/login?invited=accepted";
		if (orgPublicId != null && !orgPublicId.isBlank()) {
			fallback = fallback + "&organization=" + orgPublicId;
		}
		if (clientId == null || clientId.isBlank()) {
			return fallback;
		}
		OAuth2Client client = this.oauth2ClientService.findByClientId(realm.id(), clientId).orElse(null);
		if (client == null || !client.enabled() || client.applicationLoginUri() == null
				|| client.applicationLoginUri().isBlank()) {
			return fallback;
		}
		return SafeRedirectValidator.resolvePostLoginRedirect(client.applicationLoginUri().trim(), true, fallback);
	}

	private OrganizationLookup requireOrganizationLookup() {
		if (this.organizationLookup == null) {
			throw new IllegalStateException("OrganizationLookup is not configured");
		}
		return this.organizationLookup;
	}

	private static void validateUsableInvitation(UserInvitation invitation, Instant now) {
		if (invitation.isAccepted()) {
			throw new InvalidInvitationTokenException("Invitation has already been accepted");
		}
		if (invitation.isRevoked()) {
			throw new InvalidInvitationTokenException("Invitation has been revoked");
		}
		if (invitation.isExpired(now)) {
			throw new InvalidInvitationTokenException("Invitation has expired");
		}
	}

	private static String hashRawTokenOrThrow(String rawToken) {
		if (rawToken == null || rawToken.isBlank()) {
			throw new InvalidInvitationTokenException("Invitation token is missing");
		}
		return sha256Hex(rawToken.trim());
	}

	private static String normalizeAndValidateEmail(String email) {
		if (email == null || email.isBlank()) {
			throw new IllegalArgumentException("Email address is required");
		}
		String normalized = email.trim().toLowerCase(Locale.ROOT);
		if (!RealmSmtpService.isValidEmail(normalized)) {
			throw new IllegalArgumentException("Email must be a valid email address");
		}
		return normalized;
	}

	private String generateRawToken() {
		byte[] bytes = new byte[RAW_TOKEN_BYTES];
		this.secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static void requireRealm(Realm realm) {
		if (realm == null || realm.id() == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private static void requireOrgId(UUID orgId) {
		if (orgId == null) {
			throw new IllegalArgumentException("Organization ID must not be null");
		}
	}

	private static String trimToNull(String value, int maxLength) {
		if (value == null || value.isBlank()) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.length() > maxLength ? trimmed.substring(0, maxLength) : trimmed;
	}

	private static String nonBlankOr(String preferred, String fallback) {
		if (preferred != null && !preferred.isBlank()) {
			return preferred.trim();
		}
		return fallback != null ? fallback.trim() : "";
	}

	private record NormalizedBatchItem(String email, List<Role> roles) {
	}

	private record NormalizedOrgBatchItem(String email, String connectionKey, List<OrganizationRole> roles) {
	}

}
