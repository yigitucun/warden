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
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.application.SafeRedirectValidator;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenPublicUrl;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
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
			WardenPublicUrl publicUrl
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
		this.repository = repository;
		this.userService = userService;
		this.credentialService = credentialService;
		this.roleService = roleService;
		this.oauth2ClientService = oauth2ClientService;
		this.realmSmtpService = realmSmtpService;
		this.emailTemplateService = emailTemplateService;
		this.auditLogService = auditLogService;
		this.publicUrl = publicUrl;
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

	public UserInvitationView getById(UUID realmId, UUID invitationId) {
		requireRealmId(realmId);
		if (invitationId == null) {
			throw new IllegalArgumentException("Invitation ID must not be null");
		}
		UserInvitation invitation = this.repository.findByRealmIdAndId(realmId, invitationId)
				.orElseThrow(() -> new UserInvitationNotFoundException("Invitation not found: " + invitationId));
		return toViews(realmId, List.of(invitation), now()).getFirst();
	}

	@Transactional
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

	@Transactional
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
		requireEmailDeliveryReady(realm.id());
		String validatedClientId = validateClientId(realm.id(), clientId);
		List<Role> validatedRoles = resolveRoles(realm.id(), roleIds);

		Instant now = now();
		if (this.userService.findByEmail(realm.id(), normalizedEmail).isPresent()) {
			throw new UserInvitationConflictException("A user with this email address already exists in the realm");
		}
		if (this.repository.existsActivePendingByRealmIdAndEmail(realm.id(), normalizedEmail, now)) {
			throw new UserInvitationConflictException("An active invitation already exists for this email address");
		}

		int ttlSeconds = resolveTtlSeconds(realm.id());
		String rawToken = generateRawToken();
		String tokenHash = sha256Hex(rawToken);
		Instant expiresAt = now.plusSeconds(ttlSeconds);
		String safeInviterName = trimToNull(inviterName, MAX_INVITER_NAME_LENGTH);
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

		sendInvitationEmail(realm, normalizedEmail, validatedClientId, safeInviterName, validatedRoleNames, rawToken, ttlSeconds);

		if (recordAudit) {
			this.auditLogService.record(
					realm.id(),
					inviterUserId,
					safeInviterName,
					AuditAction.USER_INVITED,
					TARGET_TYPE,
					saved.id().toString(),
					ipAddress,
					userAgent,
					normalizedEmail
			);
		}

		UserInvitationView view = UserInvitationView.from(saved, validatedRoleIds, validatedRoleNames, now);
		return new IssuedUserInvitation(view, rawToken);
	}

	@Transactional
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

		Instant now = now();
		for (NormalizedBatchItem item : normalizedItems) {
			if (this.userService.findByEmail(realm.id(), item.email()).isPresent()) {
				throw new UserInvitationConflictException("A user with email " + item.email() + " already exists in the realm");
			}
			if (this.repository.existsActivePendingByRealmIdAndEmail(realm.id(), item.email(), now)) {
				throw new UserInvitationConflictException("An active invitation already exists for " + item.email());
			}
		}

		int ttlSeconds = resolveTtlSeconds(realm.id());
		String safeInviterName = trimToNull(inviterName, MAX_INVITER_NAME_LENGTH);
		UUID validInviterUserId = resolveInviterUserIdInRealm(realm.id(), inviterUserId);
		List<IssuedUserInvitation> issued = new ArrayList<>(normalizedItems.size());

		for (NormalizedBatchItem item : normalizedItems) {
			String rawToken = generateRawToken();
			String tokenHash = sha256Hex(rawToken);
			Instant expiresAt = now.plusSeconds(ttlSeconds);
			List<UUID> roleIds = item.roles().stream().map(Role::id).toList();
			List<String> roleNames = item.roles().stream().map(Role::name).toList();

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

			sendInvitationEmail(realm, item.email(), validatedClientId, safeInviterName, roleNames, rawToken, ttlSeconds);

			this.auditLogService.record(
					realm.id(),
					inviterUserId,
					safeInviterName,
					AuditAction.USER_INVITED,
					TARGET_TYPE,
					saved.id().toString(),
					ipAddress,
					userAgent,
					item.email()
			);

			issued.add(new IssuedUserInvitation(
					UserInvitationView.from(saved, roleIds, roleNames, now),
					rawToken
			));
		}

		return List.copyOf(issued);
	}

	@Transactional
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

	@Transactional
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
		UserInvitation existing = this.repository.findByRealmIdAndId(realm.id(), invitationId)
				.orElseThrow(() -> new UserInvitationNotFoundException("Invitation not found: " + invitationId));
		if (existing.isAccepted()) {
			throw new UserInvitationConflictException("Accepted invitations cannot be resent");
		}
		if (existing.isRevoked()) {
			throw new UserInvitationConflictException("Revoked invitations cannot be resent");
		}

		Instant now = now();
		Instant cooldownUntil = existing.lastSentAt().plusSeconds(RESEND_COOLDOWN_SECONDS);
		if (cooldownUntil.isAfter(now)) {
			long waitMillis = Duration.between(now, cooldownUntil).toMillis();
			long retryAfterSeconds = Math.max(1L, (waitMillis + 999L) / 1000L);
			throw new InvitationResendCooldownException(
					"Please wait " + retryAfterSeconds + " seconds before resending this invitation",
					retryAfterSeconds
			);
		}

		requireEmailDeliveryReady(realm.id());

		int ttlSeconds = resolveTtlSeconds(realm.id());
		String rawToken = generateRawToken();
		String newTokenHash = sha256Hex(rawToken);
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

		sendInvitationEmail(
				realm,
				existing.email(),
				existing.clientId(),
				effectiveInviterName,
				roleNames,
				rawToken,
				ttlSeconds
		);

		if (recordAudit) {
			this.auditLogService.record(
					realm.id(),
					actorUserId,
					trimToNull(actorUsername, 128),
					AuditAction.USER_INVITATION_RESENT,
					TARGET_TYPE,
					existing.id().toString(),
					ipAddress,
					userAgent,
					existing.email()
			);
		}

		UserInvitation updated = new UserInvitation(
				existing.id(),
				existing.realmId(),
				existing.email(),
				newTokenHash,
				existing.clientId(),
				existing.inviterUserId(),
				existing.inviterName(),
				newExpiresAt,
				null,
				null,
				now,
				existing.createdAt(),
				now
		);
		return new IssuedUserInvitation(UserInvitationView.from(updated, roleIds, roleNames, now), rawToken);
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
				now
		);
		return UserInvitationView.from(updated, roleIds, roleNames, now);
	}

	/**
	 * Read-only lookup for the public invitation acceptance page. Never mutates or consumes the token.
	 */
	public InvitationAcceptanceDetails inspectInvitation(Realm realm, String rawToken) {
		requireRealm(realm);
		String tokenHash = hashRawTokenOrThrow(rawToken);
		UserInvitation invitation = this.repository.findByRealmIdAndTokenHash(realm.id(), tokenHash)
				.orElseThrow(() -> new InvalidInvitationTokenException("Invitation link is invalid"));
		Instant now = now();
		validateUsableInvitation(invitation, now);
		if (this.userService.findByEmail(realm.id(), invitation.email()).isPresent()) {
			throw new UserInvitationConflictException("An account with this email address already exists");
		}

		UserInvitationView view = toViews(realm.id(), List.of(invitation), now).getFirst();
		String clientName = resolveClientDisplayName(realm.id(), invitation.clientId());
		return new InvitationAcceptanceDetails(view, suggestUsername(invitation.email()), clientName);
	}

	@Transactional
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
		UserInvitation invitation = this.repository.findByRealmIdAndTokenHash(realm.id(), tokenHash)
				.orElseThrow(() -> new InvalidInvitationTokenException("Invitation link is invalid"));
		Instant now = now();
		validateUsableInvitation(invitation, now);
		if (this.userService.findByEmail(realm.id(), invitation.email()).isPresent()) {
			throw new UserInvitationConflictException("An account with this email address already exists");
		}

		this.credentialService.validatePassword(realm.id(), password);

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
		this.credentialService.setPassword(realm.id(), createdUser.id(), password);

		List<InvitationRoleRef> roleRefs = this.repository
				.findRolesByInvitationIds(realm.id(), List.of(invitation.id()))
				.getOrDefault(invitation.id(), List.of());
		for (InvitationRoleRef roleRef : roleRefs) {
			this.roleService.assignRoleToUser(realm.id(), createdUser.id(), roleRef.roleId());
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
				invitation.email()
		);

		String redirectUrl = resolvePostAcceptRedirect(realm, invitation.clientId());
		return new AcceptInvitationResult(createdUser, redirectUrl);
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
		List<UUID> ids = rows.stream().map(UserInvitation::id).toList();
		Map<UUID, List<InvitationRoleRef>> rolesByInvitation = this.repository.findRolesByInvitationIds(realmId, ids);
		List<UserInvitationView> views = new ArrayList<>(rows.size());
		for (UserInvitation row : rows) {
			List<InvitationRoleRef> refs = rolesByInvitation.getOrDefault(row.id(), List.of());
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

	private String resolvePostAcceptRedirect(Realm realm, String clientId) {
		String fallback = "/realms/" + realm.name() + "/login?invited=accepted";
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

}
