package com.yigitucun.warden;

import java.net.URI;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.sql.DataSource;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.recovery.application.PasswordRecoveryService;
import com.yigitucun.warden.registration.application.RegistrationService;
import com.yigitucun.warden.token.application.ActionTokenService;
import com.yigitucun.warden.token.application.IssuedActionToken;
import com.yigitucun.warden.token.domain.ActionTokenType;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.application.WebhookUrlValidator;
import com.yigitucun.warden.webhook.application.WebhookWithSecret;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.reset;

class NonTransactionalIoAndCryptoIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RegistrationService registrationService;

	@Autowired
	private PasswordRecoveryService passwordRecoveryService;

	@Autowired
	private RealmSmtpService realmSmtpService;

	@Autowired
	private ActionTokenService actionTokenService;

	@Autowired
	private WebhookService webhookService;

	@Autowired
	private UserInvitationService userInvitationService;

	@Autowired
	private EmailMfaService emailMfaService;

	@Autowired
	private DataSource dataSource;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	@MockitoSpyBean
	private PasswordEncoder passwordEncoder;

	@MockitoSpyBean
	private WebhookUrlValidator webhookUrlValidator;

	private Realm acme;

	@BeforeEach
	void setUp() {
		reset(this.emailSender);
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm created = this.realmService.create("non-tx-" + suffix, "Non-Tx Realm");
		this.acme = this.realmService.updateSelfServiceSettings(created.id(), true, true, true);
		this.realmSmtpService.saveSettings(
				this.acme.id(), true, "smtp.nontx.test", 587, null, null,
				"noreply@nontx.test", "NonTx", true, false);
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM email_mfa_challenges WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM user_invitations WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM webhook_deliveries WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM realm_webhooks WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM user_action_tokens WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM realm_smtp_settings WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.userService.findAllByRealm(this.acme.id()).forEach(u -> {
			this.credentialService.deleteAllForUser(this.acme.id(), u.id());
			this.userService.delete(this.acme.id(), u.id());
		});
		this.realmService.findById(this.acme.id()).ifPresent(r -> this.realmService.delete(r.id()));
	}

	@Test
	void registrationAndPasswordRecoveryRunPasswordHashingAndSmtpOutsideDbTransactions() {
		AtomicBoolean smtpSawActiveTx = new AtomicBoolean(true);
		AtomicInteger smtpActiveConnections = new AtomicInteger(-1);
		AtomicBoolean encodeSawActiveTx = new AtomicBoolean(true);

		doAnswer(inv -> {
			smtpSawActiveTx.set(TransactionSynchronizationManager.isActualTransactionActive());
			if (this.dataSource instanceof HikariDataSource hikari) {
				smtpActiveConnections.set(hikari.getHikariPoolMXBean().getActiveConnections());
			}
			return null;
		}).when(this.emailSender).send(any(), anyString(), anyString(), anyString(), anyString());

		doAnswer(inv -> {
			encodeSawActiveTx.set(TransactionSynchronizationManager.isActualTransactionActive());
			return inv.callRealMethod();
		}).when(this.passwordEncoder).encode(any(CharSequence.class));

		// 1. Registration: both Argon2 encode AND SMTP send run outside any DB transaction (0 active HikariCP connections)
		User registered = this.registrationService.register(
				this.acme, "alice", "alice@nontx.test", "Alice", "Test",
				"StrongPass123!", "http://localhost:8080", "127.0.0.1", "JUnit");
		assertThat(registered.id()).isNotNull();
		assertThat(encodeSawActiveTx.get()).isFalse();
		assertThat(smtpSawActiveTx.get()).isFalse();
		if (this.dataSource instanceof HikariDataSource) {
			assertThat(smtpActiveConnections.get()).isZero();
		}

		// 2. Password reset request: SMTP send runs AFTER commit with 0 active HikariCP connections
		this.userService.setEmailVerified(this.acme.id(), registered.id(), true);
		smtpSawActiveTx.set(true);
		smtpActiveConnections.set(-1);
		this.passwordRecoveryService.requestPasswordReset(
				this.acme, "alice@nontx.test", "http://localhost:8080", "127.0.0.1", "JUnit");
		assertThat(smtpSawActiveTx.get()).isFalse();
		if (this.dataSource instanceof HikariDataSource) {
			assertThat(smtpActiveConnections.get()).isZero();
		}

		// 3. Password reset completion: Argon2 encode runs outside DB transaction
		encodeSawActiveTx.set(true);
		IssuedActionToken token = this.actionTokenService.issueToken(
				this.acme.id(), registered.id(), ActionTokenType.PASSWORD_RESET);
		this.passwordRecoveryService.completePasswordReset(
				this.acme, token.rawToken(), "UpdatedPass456!", "127.0.0.1", "JUnit");
		assertThat(encodeSawActiveTx.get()).isFalse();

		// 4. Direct CredentialService.setPassword: Argon2 encode runs outside DB transaction
		encodeSawActiveTx.set(true);
		this.credentialService.setPassword(this.acme.id(), registered.id(), "DirectPass789!");
		assertThat(encodeSawActiveTx.get()).isFalse();
	}

	@Test
	void webhookCreateAndUpdateRunDnsValidationOutsideDbTransactions() {
		AtomicBoolean dnsSawActiveTx = new AtomicBoolean(true);
		doAnswer(inv -> {
			dnsSawActiveTx.set(TransactionSynchronizationManager.isActualTransactionActive());
			return URI.create(inv.getArgument(0));
		}).when(this.webhookUrlValidator).validateAndResolve(anyString());

		WebhookWithSecret created = this.webhookService.create(
				this.acme.id(),
				"Non-Tx Webhook",
				"https://hooks.example.test/events",
				true,
				List.of("USER_CREATED")
		);
		assertThat(dnsSawActiveTx.get()).isFalse();

		dnsSawActiveTx.set(true);
		this.webhookService.update(
				this.acme.id(),
				created.webhook().id(),
				"Updated Webhook",
				"https://hooks.example.test/events-v2",
				true,
				List.of("USER_UPDATED")
		);
		assertThat(dnsSawActiveTx.get()).isFalse();
	}

	@Test
	void invitationsAndEmailMfaRunArgon2AndSmtpOutsideDbTransactions() {
		AtomicBoolean smtpSawActiveTx = new AtomicBoolean(true);
		AtomicInteger smtpActiveConnections = new AtomicInteger(-1);
		AtomicBoolean encodeSawActiveTx = new AtomicBoolean(true);

		doAnswer(inv -> {
			smtpSawActiveTx.set(TransactionSynchronizationManager.isActualTransactionActive());
			if (this.dataSource instanceof HikariDataSource hikari) {
				smtpActiveConnections.set(hikari.getHikariPoolMXBean().getActiveConnections());
			}
			return null;
		}).when(this.emailSender).send(any(), anyString(), anyString(), anyString(), anyString());

		doAnswer(inv -> {
			encodeSawActiveTx.set(TransactionSynchronizationManager.isActualTransactionActive());
			return inv.callRealMethod();
		}).when(this.passwordEncoder).encode(any(CharSequence.class));

		// 1. UserInvitationService.createInvitation: SMTP runs outside DB transaction (0 active connections)
		IssuedUserInvitation issued = this.userInvitationService.createInvitation(
				this.acme, "bob@nontx.test", List.of(), null, null, "admin", "127.0.0.1", "JUnit");
		assertThat(smtpSawActiveTx.get()).isFalse();
		if (this.dataSource instanceof HikariDataSource) {
			assertThat(smtpActiveConnections.get()).isZero();
		}

		// 2. UserInvitationService.acceptInvitation: Argon2 encode runs outside DB transaction
		encodeSawActiveTx.set(true);
		var accepted = this.userInvitationService.acceptInvitation(
				this.acme, issued.rawToken(), "bob", "Bob", "Tester", "StrongPass123!", "127.0.0.1", "JUnit");
		assertThat(encodeSawActiveTx.get()).isFalse();

		// 3. EmailMfaService.sendChallenge: SMTP runs outside DB transaction (0 active connections)
		Realm emailMfaRealm = this.realmService.updateEmailMfaConfig(this.acme.id(), true, 6, 5);
		User enrolledUser = this.userService.setEmailMfaEnabled(emailMfaRealm.id(), accepted.user().id(), true);
		smtpSawActiveTx.set(true);
		smtpActiveConnections.set(-1);
		this.emailMfaService.sendChallenge(emailMfaRealm, enrolledUser, "127.0.0.1", "JUnit");
		assertThat(smtpSawActiveTx.get()).isFalse();
		if (this.dataSource instanceof HikariDataSource) {
			assertThat(smtpActiveConnections.get()).isZero();
		}
	}

}
