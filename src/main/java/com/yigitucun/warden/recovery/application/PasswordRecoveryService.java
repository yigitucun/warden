package com.yigitucun.warden.recovery.application;

import java.time.Duration;
import java.util.Map;
import java.util.Optional;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.application.RenderedEmail;
import com.yigitucun.warden.email.application.TransactionalEmailTemplateService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.token.application.ActionTokenService;
import com.yigitucun.warden.token.application.IssuedActionToken;
import com.yigitucun.warden.token.domain.ActionTokenType;
import com.yigitucun.warden.token.domain.UserActionToken;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.util.UriComponentsBuilder;

@Service
public class PasswordRecoveryService {

	private static final Logger log = LoggerFactory.getLogger(PasswordRecoveryService.class);

	private final UserService userService;
	private final CredentialService credentialService;
	private final ActionTokenService actionTokenService;
	private final UserSessionService userSessionService;
	private final RealmSmtpService realmSmtpService;
	private final EmailSender emailSender;
	private final TransactionalEmailTemplateService emailTemplateService;
	private final EmailTemplateService managedEmailTemplateService;
	private final AuditLogService auditLogService;
	private final @Nullable TrustedDeviceService trustedDeviceService;
	private final TransactionOperations writeTx;

	@Autowired
	public PasswordRecoveryService(
			UserService userService,
			CredentialService credentialService,
			ActionTokenService actionTokenService,
			UserSessionService userSessionService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			TransactionalEmailTemplateService emailTemplateService,
			EmailTemplateService managedEmailTemplateService,
			AuditLogService auditLogService,
			@Nullable TrustedDeviceService trustedDeviceService,
			PlatformTransactionManager transactionManager
	) {
		this.userService = userService;
		this.credentialService = credentialService;
		this.actionTokenService = actionTokenService;
		this.userSessionService = userSessionService;
		this.realmSmtpService = realmSmtpService;
		this.emailSender = emailSender;
		this.emailTemplateService = emailTemplateService;
		this.managedEmailTemplateService = managedEmailTemplateService;
		this.auditLogService = auditLogService;
		this.trustedDeviceService = trustedDeviceService;
		this.writeTx = transactionManager != null
				? new TransactionTemplate(transactionManager)
				: TransactionOperations.withoutTransaction();
	}

	public PasswordRecoveryService(
			UserService userService,
			CredentialService credentialService,
			ActionTokenService actionTokenService,
			UserSessionService userSessionService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			TransactionalEmailTemplateService emailTemplateService,
			EmailTemplateService managedEmailTemplateService,
			AuditLogService auditLogService,
			PlatformTransactionManager transactionManager
	) {
		this(
				userService,
				credentialService,
				actionTokenService,
				userSessionService,
				realmSmtpService,
				emailSender,
				emailTemplateService,
				managedEmailTemplateService,
				auditLogService,
				null,
				transactionManager
		);
	}

	public PasswordRecoveryService(
			UserService userService,
			CredentialService credentialService,
			ActionTokenService actionTokenService,
			UserSessionService userSessionService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			TransactionalEmailTemplateService emailTemplateService,
			AuditLogService auditLogService
	) {
		this(
				userService,
				credentialService,
				actionTokenService,
				userSessionService,
				realmSmtpService,
				emailSender,
				emailTemplateService,
				null,
				auditLogService,
				null,
				null
		);
	}

	public void requestPasswordReset(
			Realm realm,
			String email,
			String baseUrl,
			String ipAddress,
			String userAgent
	) {
		if (realm == null || !realm.passwordResetEnabled()) {
			throw new IllegalStateException("Password reset is not enabled for this realm");
		}
		if (email == null || email.isBlank()) {
			return;
		}
		if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
			return;
		}
		if (this.managedEmailTemplateService != null
				&& !this.managedEmailTemplateService.getOrDefault(realm.id(), EmailTemplateKey.PASSWORD_RESET).enabled()) {
			return;
		}

		Duration resetTtl = resolveResetTtl(realm.id());
		PendingResetEmail pending = this.writeTx.execute(status -> {
			Optional<User> userOpt = this.userService.findByEmail(realm.id(), email);
			if (userOpt.isEmpty() || !userOpt.get().enabled()) {
				return null;
			}
			User user = userOpt.get();
			if (realm.emailVerificationRequired() && !user.emailVerified()) {
				return null;
			}
			IssuedActionToken issued = this.actionTokenService.issueToken(
					realm.id(),
					user.id(),
					ActionTokenType.PASSWORD_RESET,
					resetTtl
			);
			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.PASSWORD_RESET_REQUESTED,
					"USER",
					user.id().toString(),
					ipAddress,
					userAgent,
					null
			);
			return new PendingResetEmail(user, issued.rawToken());
		});

		if (pending == null) {
			return;
		}

		// DB transaction is committed and connection released back to HikariCP before blocking SMTP I/O.
		String resetUrl = UriComponentsBuilder.fromUriString(baseUrl)
				.path("/realms/{realm}/reset-password")
				.queryParam("token", pending.rawToken())
				.buildAndExpand(realm.name())
				.toUriString();

		if (this.managedEmailTemplateService != null) {
			this.managedEmailTemplateService.sendTransactionalEmail(
					realm,
					EmailTemplateKey.PASSWORD_RESET,
					pending.user(),
					null,
					Map.of("url", resetUrl)
			);
			return;
		}

		String realmDisplay = realm.displayName() != null ? realm.displayName() : realm.name();
		RenderedEmail rendered = this.emailTemplateService.renderPasswordReset(
				realmDisplay,
				pending.user().username(),
				resetUrl
		);
		try {
			this.emailSender.send(
					realm.id(),
					pending.user().email(),
					rendered.subject(),
					rendered.plainTextBody(),
					rendered.htmlBody()
			);
		}
		catch (EmailDeliveryException ex) {
			log.warn("Failed to deliver password reset email for user {} in realm {}", pending.user().id(), realm.id());
		}
	}

	private Duration resolveResetTtl(java.util.UUID realmId) {
		if (this.managedEmailTemplateService == null) {
			return ActionTokenType.PASSWORD_RESET.ttl();
		}
		RealmEmailTemplate template = this.managedEmailTemplateService.getOrDefault(
				realmId, EmailTemplateKey.PASSWORD_RESET);
		return Duration.ofSeconds(template.effectiveUrlLifetimeSeconds());
	}

	@Transactional(readOnly = true)
	public void verifyResetToken(Realm realm, String rawToken) {
		if (realm == null || !realm.passwordResetEnabled()) {
			throw new IllegalStateException("Password reset is not enabled for this realm");
		}
		this.actionTokenService.verifyToken(realm.id(), ActionTokenType.PASSWORD_RESET, rawToken);
	}

	@Transactional(readOnly = true)
	public Optional<User> findUserForResetToken(Realm realm, String rawToken) {
		if (realm == null || !realm.passwordResetEnabled()) {
			throw new IllegalStateException("Password reset is not enabled for this realm");
		}
		UserActionToken verified = this.actionTokenService.verifyToken(
				realm.id(), ActionTokenType.PASSWORD_RESET, rawToken);
		return this.userService.findById(realm.id(), verified.userId());
	}

	public void completePasswordReset(
			Realm realm,
			String rawToken,
			String newPassword,
			String ipAddress,
			String userAgent
	) {
		if (realm == null || !realm.passwordResetEnabled()) {
			throw new IllegalStateException("Password reset is not enabled for this realm");
		}
		UserActionToken verified = this.actionTokenService.verifyToken(realm.id(), ActionTokenType.PASSWORD_RESET, rawToken);
		// Validate password policy, history, and Argon2 hashing outside any DB transaction.
		this.credentialService.validatePassword(realm.id(), newPassword);
		this.credentialService.assertPasswordNotReused(realm.id(), verified.userId(), newPassword);
		String encodedPassword = this.credentialService.encodeValidatedPassword(realm.id(), newPassword);

		this.writeTx.executeWithoutResult(status -> {
			UserActionToken consumed = this.actionTokenService.consumeToken(
					realm.id(),
					ActionTokenType.PASSWORD_RESET,
					rawToken
			);
			this.credentialService.setEncodedPassword(realm.id(), consumed.userId(), encodedPassword);
			User user = this.userService.unlock(realm.id(), consumed.userId());
			this.userSessionService.revokeAllUserSessions(realm.id(), user.id());
			if (this.trustedDeviceService != null) {
				this.trustedDeviceService.revokeAllDevices(realm.id(), user.id());
			}

			this.auditLogService.record(
					realm.id(),
					user.id(),
					user.username(),
					AuditAction.PASSWORD_RESET_COMPLETED,
					"USER",
					user.id().toString(),
					ipAddress,
					userAgent,
					null
			);
		});
	}

	private record PendingResetEmail(User user, String rawToken) {
	}

}
