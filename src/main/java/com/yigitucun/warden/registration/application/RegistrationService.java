package com.yigitucun.warden.registration.application;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.token.application.ActionTokenService;
import com.yigitucun.warden.token.application.IssuedActionToken;
import com.yigitucun.warden.token.domain.ActionTokenType;
import com.yigitucun.warden.token.domain.UserActionToken;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenLocalizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.util.HtmlUtils;
import org.springframework.web.util.UriComponentsBuilder;

@Service
public class RegistrationService {

	private static final Logger log = LoggerFactory.getLogger(RegistrationService.class);

	private final UserService userService;
	private final CredentialService credentialService;
	private final ActionTokenService actionTokenService;
	private final RealmSmtpService realmSmtpService;
	private final EmailSender emailSender;
	private final AuditLogService auditLogService;
	private final WardenLocalizer localizer;

	public RegistrationService(
			UserService userService,
			CredentialService credentialService,
			ActionTokenService actionTokenService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			AuditLogService auditLogService,
			WardenLocalizer localizer
	) {
		this.userService = userService;
		this.credentialService = credentialService;
		this.actionTokenService = actionTokenService;
		this.realmSmtpService = realmSmtpService;
		this.emailSender = emailSender;
		this.auditLogService = auditLogService;
		this.localizer = localizer;
	}

	@Transactional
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

		this.credentialService.validatePassword(realm.id(), rawPassword);
		User created = this.userService.create(realm.id(), username, email, firstName, lastName);
		this.credentialService.setPassword(realm.id(), created.id(), rawPassword);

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

		if (realm.emailVerificationRequired()) {
			IssuedActionToken issued = this.actionTokenService.issueToken(
					realm.id(),
					created.id(),
					ActionTokenType.EMAIL_VERIFICATION
			);
			sendVerificationEmailIfEnabled(realm, created, issued.rawToken(), baseUrl);
		}
		return created;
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

	private void sendVerificationEmailIfEnabled(Realm realm, User user, String rawToken, String baseUrl) {
		if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
			return;
		}
		String realmDisplay = realm.displayName() != null ? realm.displayName() : realm.name();
		String verifyUrl = UriComponentsBuilder.fromUriString(baseUrl)
				.path("/realms/{realm}/verify-email")
				.queryParam("token", rawToken)
				.buildAndExpand(realm.name())
				.toUriString();

		String subject = this.localizer.text("selfService.email.verify.subject", realmDisplay);
		String plainBody = this.localizer.text("selfService.email.verify.plainBody", realmDisplay, verifyUrl);
		String htmlBody = this.localizer.text(
				"selfService.email.verify.htmlBody",
				HtmlUtils.htmlEscape(realmDisplay),
				HtmlUtils.htmlEscape(verifyUrl)
		);
		try {
			this.emailSender.send(realm.id(), user.email(), subject, plainBody, htmlBody);
		}
		catch (EmailDeliveryException ex) {
			log.warn("Failed to deliver verification email for user {} in realm {}", user.id(), realm.id());
		}
	}

}
