package com.yigitucun.warden.invitation.application;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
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
import com.yigitucun.warden.invitation.domain.UserInvitation;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import com.yigitucun.warden.invitation.infrastructure.UserInvitationRepository;
import com.yigitucun.warden.invitation.infrastructure.UserInvitationRepository.InvitationRoleRef;
import com.yigitucun.warden.organization.application.OrganizationAccessDeniedException;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.security.application.SafeRedirectValidator;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;

import static com.yigitucun.warden.invitation.application.InvitationSupport.TARGET_TYPE;
import static com.yigitucun.warden.invitation.application.InvitationSupport.createReadTx;
import static com.yigitucun.warden.invitation.application.InvitationSupport.createWriteTx;
import static com.yigitucun.warden.invitation.application.InvitationSupport.hashRawTokenOrThrow;
import static com.yigitucun.warden.invitation.application.InvitationSupport.nonBlankOr;
import static com.yigitucun.warden.invitation.application.InvitationSupport.now;
import static com.yigitucun.warden.invitation.application.InvitationSupport.requireOrganizationLookup;
import static com.yigitucun.warden.invitation.application.InvitationSupport.requireRealm;
import static com.yigitucun.warden.invitation.application.InvitationSupport.suggestUsername;
import static com.yigitucun.warden.invitation.application.InvitationSupport.validateUsableInvitation;

@Component
class InvitationAcceptanceService {

	private final UserInvitationRepository repository;
	private final InvitationSupport support;
	private final UserService userService;
	private final CredentialService credentialService;
	private final RoleService roleService;
	private final OAuth2ClientService oauth2ClientService;
	private final AuditLogService auditLogService;
	private final @Nullable OrganizationLookup organizationLookup;
	private final @Nullable AttackProtectionPolicyService attackProtectionPolicyService;
	private final @Nullable AccessRuleService accessRuleService;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	InvitationAcceptanceService(
			UserInvitationRepository repository,
			InvitationSupport support,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			OAuth2ClientService oauth2ClientService,
			AuditLogService auditLogService,
			@Nullable OrganizationLookup organizationLookup,
			@Nullable AttackProtectionPolicyService attackProtectionPolicyService,
			@Nullable AccessRuleService accessRuleService,
			@Nullable PlatformTransactionManager transactionManager
	) {
		this.repository = repository;
		this.support = support;
		this.userService = userService;
		this.credentialService = credentialService;
		this.roleService = roleService;
		this.oauth2ClientService = oauth2ClientService;
		this.auditLogService = auditLogService;
		this.organizationLookup = organizationLookup;
		this.attackProtectionPolicyService = attackProtectionPolicyService;
		this.accessRuleService = accessRuleService;
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
	}

	InvitationAcceptanceDetails inspectInvitation(
			Realm realm,
			String rawToken,
			@Nullable UUID authenticatedUserId,
			Clock clock
	) {
		requireRealm(realm);
		String tokenHash = hashRawTokenOrThrow(rawToken);
		UserInvitation invitation = this.repository.findByRealmIdAndTokenHash(realm.id(), tokenHash)
				.orElseThrow(() -> new InvalidInvitationTokenException("Invitation link is invalid"));
		Instant now = now(clock);
		validateUsableInvitation(invitation, now);

		User existingUser = this.userService.findByEmail(realm.id(), invitation.email()).orElse(null);
		if (!invitation.isOrganizationInvitation()) {
			if (existingUser != null) {
				throw new UserInvitationConflictException("An account with this email address already exists");
			}
			UserInvitationView view = this.support.toViews(realm.id(), List.of(invitation), now).getFirst();
			String clientName = resolveClientDisplayName(realm.id(), invitation.clientId());
			return new InvitationAcceptanceDetails(view, suggestUsername(invitation.email()), clientName);
		}

		Organization org = requireOrganizationLookup(this.organizationLookup).getById(realm.id(), invitation.organizationId());
		UserInvitationView view = this.support.toViews(realm.id(), List.of(invitation), now).getFirst();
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

	AcceptInvitationResult acceptInvitation(
			Realm realm,
			String rawToken,
			String username,
			String firstName,
			String lastName,
			String password,
			String ipAddress,
			String userAgent,
			Clock clock
	) {
		requireRealm(realm);
		String tokenHash = hashRawTokenOrThrow(rawToken);
		Instant now = now(clock);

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
				OrganizationLookup orgLookup = requireOrganizationLookup(this.organizationLookup);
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

	AcceptInvitationResult acceptOrgInvitationForExistingUser(
			Realm realm,
			String rawToken,
			@Nullable UUID authenticatedUserId,
			String password,
			String ipAddress,
			String userAgent,
			String clientKey,
			Clock clock
	) {
		requireRealm(realm);
		String tokenHash = hashRawTokenOrThrow(rawToken);
		Instant now = now(clock);

		record ExistingTarget(UserInvitation invitation, Organization org, User existingUser) {
		}

		ExistingTarget target = this.readTx.execute(status -> {
			UserInvitation invitation = this.repository.findByRealmIdAndTokenHash(realm.id(), tokenHash)
					.orElseThrow(() -> new InvalidInvitationTokenException("Invitation link is invalid"));
			validateUsableInvitation(invitation, now);
			if (!invitation.isOrganizationInvitation()) {
				throw new UserInvitationConflictException("Only organization invitations can be accepted by an existing account");
			}
			OrganizationLookup orgLookup = requireOrganizationLookup(this.organizationLookup);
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
			requireOrganizationLookup(this.organizationLookup).ensureMemberWithOrgRoles(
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

}
