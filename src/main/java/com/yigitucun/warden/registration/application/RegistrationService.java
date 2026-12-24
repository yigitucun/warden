package com.yigitucun.warden.registration.application;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.application.RenderedEmail;
import com.yigitucun.warden.email.application.TransactionalEmailTemplateService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.token.application.ActionTokenService;
import com.yigitucun.warden.token.application.IssuedActionToken;
import com.yigitucun.warden.token.domain.ActionTokenType;
import com.yigitucun.warden.token.domain.UserActionToken;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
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
	private final AuditLogService auditLogService;
	private final TransactionOperations writeTx;

	@Autowired
	public RegistrationService(
			UserService userService,
			CredentialService credentialService,
			ActionTokenService actionTokenService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			TransactionalEmailTemplateService emailTemplateService,
			AuditLogService auditLogService,
			PlatformTransactionManager transactionManager
	) {
		this.userService = userService;
		this.credentialService = credentialService;
		this.actionTokenService = actionTokenService;
		this.realmSmtpService = realmSmtpService;
		this.emailSender = emailSender;
		this.emailTemplateService = emailTemplateService;
		this.auditLogService = auditLogService;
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
			AuditLogService auditLogService
	) {
		this(
				userService,
				credentialService,
				actionTokenService,
				realmSmtpService,
				emailSender,
				emailTemplateService,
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
		if (realm == null || !realm.registrationEnabled()) {
			throw new IllegalStateException("Self-registration is not enabled for this realm");
		}
		if (email == null || email.isBlank()) {
			throw new IllegalArgumentException("Email must not be blank");
		}

		// Hash password outside the DB transaction so Argon2 never holds a HikariCP connection.
		String encodedPassword = this.credentialService.encodeValidatedPassword(realm.id(), rawPassword);

		RegistrationOutcome outcome = this.writeTx.execute(status -> {
			User created = this.userService.create(realm.id(), username, email, firstName, lastName);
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
			if (realm.emailVerificationRequired()) {
				IssuedActionToken issued = this.actionTokenService.issueToken(
						realm.id(),
						created.id(),
						ActionTokenType.EMAIL_VERIFICATION
				);
				rawVerificationToken = issued.rawToken();
			}
			return new RegistrationOutcome(created, rawVerificationToken);
		});

		// DB transaction is committed and connection released back to HikariCP before blocking SMTP I/O.
		if (outcome.rawVerificationToken() != null && this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
			sendVerificationEmailNow(realm, outcome.user(), outcome.rawVerificationToken(), baseUrl);
		}
		return outcome.user();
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
		return verified;
	}

	public boolean sendVerificationEmail(Realm realm, User user, String baseUrl) {
		if (realm == null || user == null || user.email() == null || user.email().isBlank() || user.emailVerified()) {
			return false;
		}
		if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
			return false;
		}
		IssuedActionToken issued = this.writeTx.execute(status -> this.actionTokenService.issueToken(
				realm.id(),
				user.id(),
				ActionTokenType.EMAIL_VERIFICATION
		));
		// DB transaction is committed and connection released before blocking SMTP I/O.
		sendVerificationEmailNow(realm, user, issued.rawToken(), baseUrl);
		return true;
	}

	private void sendVerificationEmailNow(Realm realm, User user, String rawToken, String baseUrl) {
		String realmDisplay = realm.displayName() != null ? realm.displayName() : realm.name();
		String verifyUrl = UriComponentsBuilder.fromUriString(baseUrl)
				.path("/realms/{realm}/verify-email")
				.queryParam("token", rawToken)
				.buildAndExpand(realm.name())
				.toUriString();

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
		}
		catch (EmailDeliveryException ex) {
			log.warn("Failed to deliver verification email for user {} in realm {}", user.id(), realm.id());
		}
	}

	private record RegistrationOutcome(User user, String rawVerificationToken) {
	}

}
