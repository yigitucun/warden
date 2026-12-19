package com.yigitucun.warden.recovery.application;

import java.util.Optional;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.session.application.UserSessionService;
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
public class PasswordRecoveryService {

	private static final Logger log = LoggerFactory.getLogger(PasswordRecoveryService.class);

	private final UserService userService;
	private final CredentialService credentialService;
	private final ActionTokenService actionTokenService;
	private final UserSessionService userSessionService;
	private final RealmSmtpService realmSmtpService;
	private final EmailSender emailSender;
	private final AuditLogService auditLogService;
	private final WardenLocalizer localizer;

	public PasswordRecoveryService(
			UserService userService,
			CredentialService credentialService,
			ActionTokenService actionTokenService,
			UserSessionService userSessionService,
			RealmSmtpService realmSmtpService,
			EmailSender emailSender,
			AuditLogService auditLogService,
			WardenLocalizer localizer
	) {
		this.userService = userService;
		this.credentialService = credentialService;
		this.actionTokenService = actionTokenService;
		this.userSessionService = userSessionService;
		this.realmSmtpService = realmSmtpService;
		this.emailSender = emailSender;
		this.auditLogService = auditLogService;
		this.localizer = localizer;
	}

	@Transactional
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
		Optional<User> userOpt = this.userService.findByEmail(realm.id(), email);
		if (userOpt.isEmpty() || !userOpt.get().enabled()) {
			return;
		}
		if (!this.realmSmtpService.getOrDefaults(realm.id()).enabled()) {
			return;
		}

		User user = userOpt.get();
		IssuedActionToken issued = this.actionTokenService.issueToken(
				realm.id(),
				user.id(),
				ActionTokenType.PASSWORD_RESET
		);

		String realmDisplay = realm.displayName() != null ? realm.displayName() : realm.name();
		String resetUrl = UriComponentsBuilder.fromUriString(baseUrl)
				.path("/realms/{realm}/reset-password")
				.queryParam("token", issued.rawToken())
				.buildAndExpand(realm.name())
				.toUriString();

		String subject = this.localizer.text("selfService.email.reset.subject", realmDisplay);
		String plainBody = this.localizer.text("selfService.email.reset.plainBody", realmDisplay, resetUrl);
		String htmlBody = this.localizer.text(
				"selfService.email.reset.htmlBody",
				HtmlUtils.htmlEscape(realmDisplay),
				HtmlUtils.htmlEscape(resetUrl)
		);
		try {
			this.emailSender.send(realm.id(), user.email(), subject, plainBody, htmlBody);
		}
		catch (EmailDeliveryException ex) {
			log.warn("Failed to deliver password reset email for user {} in realm {}", user.id(), realm.id());
		}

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
	}

	@Transactional(readOnly = true)
	public void verifyResetToken(Realm realm, String rawToken) {
		if (realm == null || !realm.passwordResetEnabled()) {
			throw new IllegalStateException("Password reset is not enabled for this realm");
		}
		this.actionTokenService.verifyToken(realm.id(), ActionTokenType.PASSWORD_RESET, rawToken);
	}

	@Transactional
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
		this.actionTokenService.verifyToken(realm.id(), ActionTokenType.PASSWORD_RESET, rawToken);
		this.credentialService.validatePassword(realm.id(), newPassword);

		UserActionToken consumed = this.actionTokenService.consumeToken(
				realm.id(),
				ActionTokenType.PASSWORD_RESET,
				rawToken
		);
		this.credentialService.setPassword(realm.id(), consumed.userId(), newPassword);
		User user = this.userService.unlock(realm.id(), consumed.userId());
		this.userSessionService.revokeAllUserSessions(realm.id(), user.id());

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
	}

}
