package com.yigitucun.warden.registration.application;

import java.time.Duration;
import java.util.Map;

import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.application.EmailIdentifierNormalizer;
import com.yigitucun.warden.accesscontrol.application.SignupAccessDecision;
import com.yigitucun.warden.accesscontrol.application.SignupBlockedException;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.application.RenderedEmail;
import com.yigitucun.warden.email.application.TransactionalEmailTemplateService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.email.domain.RealmEmailTemplate;
import com.yigitucun.warden.passwordless.application.PasswordlessAuthService;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.Realm;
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
public class RegistrationService {

	private static final Logger log = LoggerFactory.getLogger(RegistrationService.class);

	private final UserService userService;
	private final CredentialService credentialService;
	private final ActionTokenService actionTokenService;
	private final RealmSmtpService realmSmtpService;
	private final EmailSender emailSender;
	private final TransactionalEmailTemplateService emailTemplateService;
	private final EmailTemplateService managedEmailTemplateService;
	private final AuditLogService auditLogService;
	private final @Nullable AccessRuleService accessRuleService;
	private final @Nullable PasswordlessAuthService passwordlessAuthService;
	private final TransactionOperations writeTx;

	@Autowired
	public RegistrationService(
			UserService userService,
			CredentialService credentialService,
			ActionTokenService actionTokenService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			TransactionalEmailTemplateService emailTemplateService,
			EmailTemplateService managedEmailTemplateService,
			AuditLogService auditLogService,
			@Nullable AccessRuleService accessRuleService,
			@Nullable PasswordlessAuthService passwordlessAuthService,
			PlatformTransactionManager transactionManager
	) {
		this.userService = userService;
		this.credentialService = credentialService;
		this.actionTokenService = actionTokenService;
		this.realmSmtpService = realmSmtpService;
		this.emailSender = emailSender;
		this.emailTemplateService = emailTemplateService;
		this.managedEmailTemplateService = managedEmailTemplateService;
		this.auditLogService = auditLogService;
		this.accessRuleService = accessRuleService;
		this.passwordlessAuthService = passwordlessAuthService;
		this.writeTx = transactionManager != null
				? new TransactionTemplate(transactionManager)
				: TransactionOperations.withoutTransaction();
	}

	public RegistrationService(
			UserService userService,
			CredentialService credentialService,
			ActionTokenService actionTokenService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			TransactionalEmailTemplateService emailTemplateService,
			EmailTemplateService managedEmailTemplateService,
			AuditLogService auditLogService,
			@Nullable AccessRuleService accessRuleService,
			PlatformTransactionManager transactionManager
	) {
		this(
				userService,
				credentialService,
				actionTokenService,
				realmSmtpService,
				emailSender,
				emailTemplateService,
				managedEmailTemplateService,
				auditLogService,
				accessRuleService,
				null,
				transactionManager
		);
	}

	public RegistrationService(
			UserService userService,
			CredentialService credentialService,
			ActionTokenService actionTokenService,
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
				realmSmtpService,
				emailSender,
				emailTemplateService,
				managedEmailTemplateService,
				auditLogService,
				null,
				transactionManager
		);
	}

	public RegistrationService(
			UserService userService,
			CredentialService credentialService,
			ActionTokenService actionTokenService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			TransactionalEmailTemplateService emailTemplateService,
			AuditLogService auditLogService
	) {
		this(
				userService,
				credentialService,
				actionTokenService,
				realmSmtpService,
				emailSender,
				emailTemplateService,
				null,
				auditLogService,
				null
		);
	}

	public User register(
			Realm realm,
			String username,
			String email,
			String firstName,
			String lastName,
			String rawPassword,
			String baseUrl,
			String ipAddress,
			String userAgent
	) {
		if (realm == null || realm.accessMode() != AccessMode.OPEN) {
			throw new IllegalStateException("Self-registration is not enabled for this realm");
		}
		if (email == null || email.isBlank()) {
			throw new IllegalArgumentException("Email must not be blank");
		}
		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmail(email);
		if (this.accessRuleService != null) {
			SignupAccessDecision decision = this.accessRuleService.evaluateSignup(realm, normalizedEmail, false);
			if (!decision.isAllowed()) {
				throw new SignupBlockedException(decision, "Signup blocked by realm access policy: " + decision.name());
			}
		}

		// Hash password outside the DB transaction so Argon2 never holds a HikariCP connection.
		String encodedPassword = this.credentialService.encodeValidatedPassword(realm.id(), rawPassword);

		RegistrationOutcome outcome = this.writeTx.execute(status -> {
			User created = this.userService.create(realm.id(), username, normalizedEmail, firstName, lastName);
			this.credentialService.setEncodedPassword(realm.id(), created.id(), encodedPassword);

			this.auditLogService.record(
					realm.id(),
					created.id(),
					created.username(),
					AuditAction.USER_REGISTERED,
					"USER",
					created.id().toString(),
					ipAddress,
					userAgent,
					created.email()
			);

			String rawVerificationToken = null;
			String rawVerificationCode = null;
			Duration verificationTtl = resolveVerificationTtl(realm.id());
			if (realm.emailVerificationRequired()) {
				if (realm.emailVerificationLinkEnabled()) {
					IssuedActionToken issued = this.actionTokenService.issueToken(
							realm.id(),
							created.id(),
							ActionTokenType.EMAIL_VERIFICATION,
							verificationTtl
					);
					rawVerificationToken = issued.rawToken();
				}
				if (realm.emailVerificationCodeEnabled() && this.passwordlessAuthService != null) {
					rawVerificationCode = this.passwordlessAuthService.issueVerificationCode(realm, created);
				}
			}
			return new RegistrationOutcome(created, rawVerificationToken, rawVerificationCode);
		});

		// DB transaction is committed and connection released back to HikariCP before blocking SMTP I/O.
		boolean smtpEnabled = this.realmSmtpService.getOrDefaults(realm.id()).enabled();
		if (outcome.rawVerificationToken() != null && smtpEnabled) {
			sendVerificationEmailNow(realm, outcome.user(), outcome.rawVerificationToken(), baseUrl);
		}
		if (outcome.rawVerificationCode() != null && smtpEnabled && this.passwordlessAuthService != null) {
			this.passwordlessAuthService.sendVerificationCodeEmail(
					realm, outcome.user(), outcome.rawVerificationCode(), ipAddress, userAgent);
		}
		if (!realm.emailVerificationRequired() && this.managedEmailTemplateService != null) {
			this.managedEmailTemplateService.sendSecurityNotificationAsync(
					realm.id(),
					EmailTemplateKey.WELCOME_EMAIL,
					EmailRecipient.fromUser(outcome.user()),
					null,
					Map.of()
			);
		}
		return outcome.user();
	}

	/**
	 * Read-only inspection of an email verification token so link scanners/prefetchers never consume it.
	 */
	public void inspectEmailVerificationToken(Realm realm, String rawToken) {
		if (realm == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
		this.actionTokenService.verifyToken(
				realm.id(),
				ActionTokenType.EMAIL_VERIFICATION,
				rawToken
		);
	}

	@Transactional
	public User verifyEmail(Realm realm, String rawToken, String ipAddress, String userAgent) {
		if (realm == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
		UserActionToken consumed = this.actionTokenService.consumeToken(
				realm.id(),
				ActionTokenType.EMAIL_VERIFICATION,
				rawToken
		);
		User existing = this.userService.getById(realm.id(), consumed.userId());
		boolean wasVerified = existing.emailVerified();
		User verified = this.userService.setEmailVerified(realm.id(), consumed.userId(), true);
		this.auditLogService.record(
				realm.id(),
				verified.id(),
				verified.username(),
				AuditAction.EMAIL_VERIFIED,
				"USER",
				verified.id().toString(),
				ipAddress,
				userAgent,
				verified.email()
		);
		if (!wasVerified && this.managedEmailTemplateService != null) {
			this.managedEmailTemplateService.sendSecurityNotificationAsync(
					realm.id(),
					EmailTemplateKey.WELCOME_EMAIL,
					EmailRecipient.fromUser(verified),
					null,
					Map.of()
			);
		}
		return verified;
	}

	public boolean resendVerificationByEmail(Realm realm, String email, String baseUrl) {
		if (realm == null || email == null || email.isBlank()) {
			return false;
		}
		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmailLenient(email);
		if (normalizedEmail == null) {
			return false;
		}
		User user = this.userService.findByEmail(realm.id(), normalizedEmail).orElse(null);
		if (user == null || !user.enabled() || user.emailVerified()) {
			return false;
		}
		boolean sent = false;
		if (realm.emailVerificationLinkEnabled()) {
			sent = sendVerificationEmail(realm, user, baseUrl);
		}
		if (realm.emailVerificationCodeEnabled() && this.passwordlessAuthService != null) {
			sent = this.passwordlessAuthService.resendVerificationCode(realm, user, null, null) || sent;
		}
		return sent;
	}

	public boolean sendVerificationEmail(Realm realm, User user, String baseUrl) {
		if (realm == null || user == null || user.email() == null || user.email().isBlank() || user.emailVerified()) {
			return false;
		}
		if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
			return false;
		}
		if (this.managedEmailTemplateService != null
				&& !this.managedEmailTemplateService.getOrDefault(realm.id(), EmailTemplateKey.VERIFICATION_EMAIL).enabled()) {
			return false;
		}
		Duration verificationTtl = resolveVerificationTtl(realm.id());
		IssuedActionToken issued = this.writeTx.execute(status -> this.actionTokenService.issueToken(
				realm.id(),
				user.id(),
				ActionTokenType.EMAIL_VERIFICATION,
				verificationTtl
		));
		// DB transaction is committed and connection released before blocking SMTP I/O.
		return sendVerificationEmailNow(realm, user, issued.rawToken(), baseUrl);
	}

	private Duration resolveVerificationTtl(java.util.UUID realmId) {
		if (this.managedEmailTemplateService == null) {
			return ActionTokenType.EMAIL_VERIFICATION.ttl();
		}
		RealmEmailTemplate template = this.managedEmailTemplateService.getOrDefault(
				realmId, EmailTemplateKey.VERIFICATION_EMAIL);
		return Duration.ofSeconds(template.effectiveUrlLifetimeSeconds());
	}

	private boolean sendVerificationEmailNow(Realm realm, User user, String rawToken, String baseUrl) {
		String verifyUrl = UriComponentsBuilder.fromUriString(baseUrl)
				.path("/realms/{realm}/verify-email")
				.queryParam("token", rawToken)
				.buildAndExpand(realm.name())
				.toUriString();

		if (this.managedEmailTemplateService != null) {
			return this.managedEmailTemplateService.sendTransactionalEmail(
					realm,
					EmailTemplateKey.VERIFICATION_EMAIL,
					user,
					null,
					Map.of("url", verifyUrl)
			);
		}

		String realmDisplay = realm.displayName() != null ? realm.displayName() : realm.name();
		RenderedEmail rendered = this.emailTemplateService.renderEmailVerification(
				realmDisplay,
				user.username(),
				verifyUrl
		);
		try {
			this.emailSender.send(
					realm.id(),
					user.email(),
					rendered.subject(),
					rendered.plainTextBody(),
					rendered.htmlBody()
			);
			return true;
		}
		catch (EmailDeliveryException ex) {
			log.warn("Failed to deliver verification email for user {} in realm {}", user.id(), realm.id());
			return false;
		}
	}

	private record RegistrationOutcome(User user, String rawVerificationToken, String rawVerificationCode) {
	}

}
