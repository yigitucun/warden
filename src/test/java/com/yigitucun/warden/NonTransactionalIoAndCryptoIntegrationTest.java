package com.yigitucun.warden;

import java.net.InetAddress;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.sql.DataSource;

import com.yigitucun.warden.api.web.ClientApiController;
import com.yigitucun.warden.api.web.IdentityProviderApiController;
import com.yigitucun.warden.api.web.KeyApiController;
import com.yigitucun.warden.api.web.UserApiController;
import com.yigitucun.warden.api.web.WebhookApiController;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.CreateClientRequest;
import com.yigitucun.warden.api.web.dto.ClientApiDtos.PatchClientRequest;
import com.yigitucun.warden.api.web.dto.KeyApiDtos.RotateKeyRequest;
import com.yigitucun.warden.api.web.dto.RealmIntegrationApiDtos.PatchIdentityProviderRequest;
import com.yigitucun.warden.api.web.dto.UserApiDtos.CreateUserRequest;
import com.yigitucun.warden.api.web.dto.WebhookApiDtos.CreateWebhookRequest;
import com.yigitucun.warden.api.web.dto.WebhookApiDtos.UpdateWebhookRequest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.organization.application.DnsTxtResolver;
import com.yigitucun.warden.organization.application.OrganizationDomainService;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationDomainStatus;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realmconfig.application.RealmImportSummary;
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
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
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
	private OrganizationService organizationService;

	@Autowired
	private OrganizationDomainService organizationDomainService;

	@Autowired
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private WebhookApiController webhookApiController;

	@Autowired
	private ClientApiController clientApiController;

	@Autowired
	private IdentityProviderApiController identityProviderApiController;

	@Autowired
	private UserApiController userApiController;

	@Autowired
	private KeyApiController keyApiController;

	@Autowired
	private DataSource dataSource;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	@MockitoBean
	private DnsTxtResolver dnsTxtResolver;

	@MockitoBean
	private OutboundUrlValidator.DnsResolver outboundDnsResolver;

	@MockitoSpyBean
	private PasswordEncoder passwordEncoder;

	@MockitoSpyBean
	private WebhookUrlValidator webhookUrlValidator;

	@MockitoSpyBean
	private KeyEncryptionService keyEncryptionService;

	private Realm acme;
	private UUID importedRealmId;

	@BeforeEach
	void setUp() throws Exception {
		reset(this.emailSender, this.dnsTxtResolver, this.outboundDnsResolver,
				this.passwordEncoder, this.webhookUrlValidator, this.keyEncryptionService);
		doAnswer(inv -> new InetAddress[] {
				InetAddress.getByAddress(inv.getArgument(0), new byte[] { 93, (byte) 184, (byte) 216, 34 })
		}).when(this.outboundDnsResolver).resolve(anyString());
		this.importedRealmId = null;

		String suffix = UUID.randomUUID().toString().substring(0, 8);
		Realm created = this.realmService.create("non-tx-" + suffix, "Non-Tx Realm");
		this.acme = this.realmService.updateSelfServiceSettings(created.id(), true, true, true);
		this.realmSmtpService.saveSettings(
				this.acme.id(), true, "smtp.nontx.test", 587, null, null,
				"noreply@nontx.test", "NonTx", true, false);
	}

	@AfterEach
	void tearDown() {
		cleanupRealm(this.acme.id());
		if (this.importedRealmId != null) {
			cleanupRealm(this.importedRealmId);
		}
	}

	private void cleanupRealm(UUID realmId) {
		this.jdbcClient.sql("DELETE FROM email_mfa_challenges WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM user_invitations WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM webhook_deliveries WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM realm_webhooks WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM user_action_tokens WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM realm_smtp_settings WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM organization_domains WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :id").param("id", realmId).update();
		this.identityProviderService.findAllByRealm(realmId)
				.forEach(idp -> this.identityProviderService.delete(realmId, idp.id()));
		this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", realmId).update();
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", realmId).update();
		this.oauth2ClientService.findAllByRealm(realmId)
				.forEach(c -> this.oauth2ClientService.delete(realmId, c.id()));
		this.userService.findAllByRealm(realmId).forEach(u -> {
			this.credentialService.deleteAllForUser(realmId, u.id());
			this.userService.delete(realmId, u.id());
		});
		this.realmService.findById(realmId).ifPresent(r -> this.realmService.delete(r.id()));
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

	@Test
	void organizationDomainVerifyRunsDnsTxtLookupOutsideDbTransactions() {
		Organization org = this.organizationService.create(this.acme.id(), "nontx-org", "Non-Tx Org");
		OrganizationDomain domain = this.organizationDomainService.addDomain(
				this.acme.id(), org.id(), "verify.nontx.test", null, "admin", "127.0.0.1", "JUnit");

		AtomicBoolean dnsSawActiveTx = new AtomicBoolean(true);
		AtomicInteger dnsActiveConnections = new AtomicInteger(-1);
		doAnswer(inv -> {
			dnsSawActiveTx.set(TransactionSynchronizationManager.isActualTransactionActive());
			if (this.dataSource instanceof HikariDataSource hikari) {
				dnsActiveConnections.set(hikari.getHikariPoolMXBean().getActiveConnections());
			}
			return List.of(domain.txtRecordValue());
		}).when(this.dnsTxtResolver).resolveTxtRecords(anyString());

		OrganizationDomain verified = this.organizationDomainService.verifyDomain(
				this.acme.id(), org.id(), domain.id(), null, "admin", "127.0.0.1", "JUnit");

		assertThat(verified.status()).isEqualTo(OrganizationDomainStatus.VERIFIED);
		assertThat(dnsSawActiveTx.get()).isFalse();
		if (this.dataSource instanceof HikariDataSource) {
			assertThat(dnsActiveConnections.get()).isZero();
		}
	}

	@Test
	void apiControllersAndServicesRunDnsArgon2AndRsaOutsideDbTransactions() throws Exception {
		Authentication auth = new UsernamePasswordAuthenticationToken("admin", "n/a", List.of());
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setRemoteAddr("127.0.0.1");
		request.addHeader("User-Agent", "JUnit");

		AtomicBoolean webhookDnsSawTx = new AtomicBoolean(true);
		doAnswer(inv -> {
			webhookDnsSawTx.set(TransactionSynchronizationManager.isActualTransactionActive());
			return URI.create(inv.getArgument(0));
		}).when(this.webhookUrlValidator).validateAndResolve(anyString());

		AtomicBoolean outboundDnsSawTx = new AtomicBoolean(false);
		AtomicInteger outboundDnsCalls = new AtomicInteger(0);
		doAnswer(inv -> {
			outboundDnsCalls.incrementAndGet();
			if (TransactionSynchronizationManager.isActualTransactionActive()) {
				outboundDnsSawTx.set(true);
			}
			return new InetAddress[] {
					InetAddress.getByAddress(inv.getArgument(0), new byte[] { 93, (byte) 184, (byte) 216, 34 })
			};
		}).when(this.outboundDnsResolver).resolve(anyString());

		AtomicBoolean encodeSawTx = new AtomicBoolean(true);
		doAnswer(inv -> {
			encodeSawTx.set(TransactionSynchronizationManager.isActualTransactionActive());
			return inv.callRealMethod();
		}).when(this.passwordEncoder).encode(any(CharSequence.class));

		AtomicBoolean jwkEncryptSawTx = new AtomicBoolean(true);
		doAnswer(inv -> {
			EncryptionContext ctx = inv.getArgument(1);
			if (ctx != null && ctx.purpose() != null && ctx.purpose().contains("jwk")) {
				jwkEncryptSawTx.set(TransactionSynchronizationManager.isActualTransactionActive());
			}
			return inv.callRealMethod();
		}).when(this.keyEncryptionService).encrypt(anyString(), any(EncryptionContext.class));

		// 1. WebhookApiController.create & update: DNS check runs TX-free
		var webhookCreated = this.webhookApiController.create(
				this.acme.name(),
				new CreateWebhookRequest("API Hook", "https://api-hooks.example.test/v1", true, List.of("USER_CREATED")),
				auth,
				request
		).getBody();
		assertThat(webhookCreated).isNotNull();
		assertThat(webhookDnsSawTx.get()).isFalse();

		webhookDnsSawTx.set(true);
		this.webhookApiController.update(
				this.acme.name(),
				webhookCreated.id(),
				new UpdateWebhookRequest("API Hook v2", "https://api-hooks.example.test/v2", true, List.of("USER_UPDATED")),
				auth,
				request
		);
		assertThat(webhookDnsSawTx.get()).isFalse();

		// 2. ClientApiController.create & patch: Argon2id secret hash + outbound DNS check run TX-free
		encodeSawTx.set(true);
		outboundDnsSawTx.set(false);
		outboundDnsCalls.set(0);
		var clientCreated = this.clientApiController.create(
				this.acme.name(),
				new CreateClientRequest(
						"nontx-api-client",
						"NonTx Client",
						true,
						"ExplicitSecretValue123456!",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://app.example.test/cb"),
						List.of(),
						List.of("openid"),
						true,
						false,
						false,
						300,
						3600,
						null,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						false,
						false,
						"https://app.example.test/bcl",
						true
				),
				auth,
				request
		).getBody();
		assertThat(clientCreated).isNotNull();
		assertThat(encodeSawTx.get()).isFalse();
		assertThat(outboundDnsCalls.get()).isGreaterThan(0);
		assertThat(outboundDnsSawTx.get()).isFalse();

		encodeSawTx.set(true);
		outboundDnsSawTx.set(false);
		outboundDnsCalls.set(0);
		this.clientApiController.patch(
				this.acme.name(),
				"nontx-api-client",
				new PatchClientRequest(
						"NonTx Client Patched",
						true,
						"RotatedSecretValue987654!",
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						"https://app.example.test/bcl-v2",
						true
				),
				auth,
				request
		);
		assertThat(encodeSawTx.get()).isFalse();
		assertThat(outboundDnsCalls.get()).isGreaterThan(0);
		assertThat(outboundDnsSawTx.get()).isFalse();

		// 3. OAuth2ClientService.updateAuthenticationMethod: jwkSetUrl DNS check runs TX-free
		OAuth2Client storedClient = this.oauth2ClientService.findByClientId(this.acme.id(), "nontx-api-client").orElseThrow();
		outboundDnsSawTx.set(false);
		outboundDnsCalls.set(0);
		this.oauth2ClientService.updateAuthenticationMethod(
				this.acme.id(),
				storedClient.id(),
				List.of(OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT),
				"https://jwks.example.test/.well-known/jwks.json",
				"RS256",
				null,
				"admin"
		);
		assertThat(outboundDnsCalls.get()).isGreaterThan(0);
		assertThat(outboundDnsSawTx.get()).isFalse();

		// 4. IdentityProviderService.update & IdentityProviderApiController.patch: DNS checks run TX-free
		IdentityProvider idp = this.identityProviderService.create(
				this.acme.id(),
				IdentityProviderPreset.OIDC,
				"nontx-oidc",
				"NonTx OIDC",
				true,
				"idp-client-id",
				"idp-secret",
				"https://idp.example.test",
				"https://idp.example.test/authorize",
				"https://idp.example.test/token",
				"https://idp.example.test/userinfo",
				"https://idp.example.test/jwks",
				"openid email profile",
				"sub",
				"email",
				"name",
				true
		);

		outboundDnsSawTx.set(false);
		outboundDnsCalls.set(0);
		this.identityProviderService.update(
				this.acme.id(),
				idp.id(),
				"NonTx OIDC Updated",
				"idp-client-id",
				null,
				"https://idp-v2.example.test",
				"https://idp-v2.example.test/authorize",
				"https://idp-v2.example.test/token",
				"https://idp-v2.example.test/userinfo",
				"https://idp-v2.example.test/jwks",
				"openid email profile",
				"sub",
				"email",
				"name",
				true
		);
		assertThat(outboundDnsCalls.get()).isGreaterThan(0);
		assertThat(outboundDnsSawTx.get()).isFalse();

		outboundDnsSawTx.set(false);
		outboundDnsCalls.set(0);
		this.identityProviderApiController.patch(
				this.acme.name(),
				"nontx-oidc",
				new PatchIdentityProviderRequest(
						"NonTx OIDC Patched",
						true,
						null,
						null,
						"https://idp-v3.example.test",
						"https://idp-v3.example.test/authorize",
						"https://idp-v3.example.test/token",
						"https://idp-v3.example.test/userinfo",
						"https://idp-v3.example.test/jwks",
						null,
						null,
						null,
						null,
						null
				),
				auth,
				request
		);
		assertThat(outboundDnsCalls.get()).isGreaterThan(0);
		assertThat(outboundDnsSawTx.get()).isFalse();

		// 5. UserApiController.create: Argon2id password hashing runs TX-free
		encodeSawTx.set(true);
		var userCreated = this.userApiController.create(
				this.acme.name(),
				new CreateUserRequest(
						"api-nontx-user",
						"api-nontx-user@example.test",
						"Api",
						"User",
						"StrongUserPass123!",
						true,
						true
				),
				auth,
				request
		).getBody();
		assertThat(userCreated).isNotNull();
		assertThat(encodeSawTx.get()).isFalse();

		// 6. KeyApiController.rotate: RSA-2048 keygen + private JWK encryption run TX-free
		jwkEncryptSawTx.set(true);
		var keyRotated = this.keyApiController.rotate(
				this.acme.name(),
				new RotateKeyRequest("RS256"),
				auth,
				request
		).getBody();
		assertThat(keyRotated).isNotNull();
		assertThat(jwkEncryptSawTx.get()).isFalse();
	}

	@Test
	void realmImportRunsDnsValidationAndArgon2OutsideDbTransactions() throws Exception {
		AtomicBoolean outboundDnsSawTx = new AtomicBoolean(false);
		AtomicInteger outboundDnsCalls = new AtomicInteger(0);
		doAnswer(inv -> {
			outboundDnsCalls.incrementAndGet();
			if (TransactionSynchronizationManager.isActualTransactionActive()) {
				outboundDnsSawTx.set(true);
			}
			return new InetAddress[] {
					InetAddress.getByAddress(inv.getArgument(0), new byte[] { 93, (byte) 184, (byte) 216, 34 })
			};
		}).when(this.outboundDnsResolver).resolve(anyString());

		AtomicBoolean webhookDnsSawTx = new AtomicBoolean(false);
		AtomicInteger webhookDnsCalls = new AtomicInteger(0);
		doAnswer(inv -> {
			webhookDnsCalls.incrementAndGet();
			if (TransactionSynchronizationManager.isActualTransactionActive()) {
				webhookDnsSawTx.set(true);
			}
			return URI.create(inv.getArgument(0));
		}).when(this.webhookUrlValidator).validateAndResolve(anyString());

		AtomicBoolean encodeSawTx = new AtomicBoolean(false);
		AtomicInteger encodeCalls = new AtomicInteger(0);
		doAnswer(inv -> {
			encodeCalls.incrementAndGet();
			if (TransactionSynchronizationManager.isActualTransactionActive()) {
				encodeSawTx.set(true);
			}
			return inv.callRealMethod();
		}).when(this.passwordEncoder).encode(any(CharSequence.class));

		String slug = "nontx-import-" + UUID.randomUUID().toString().substring(0, 8);
		String yaml = """
				formatVersion: 1
				realm:
				  slug: %s
				  displayName: NonTx Imported Realm
				  clients:
				    - clientId: imported-app
				      clientName: Imported App
				      enabled: true
				      clientSecret: imported-secret-value-12345
				      authenticationMethods:
				        - client_secret_basic
				      grantTypes:
				        - authorization_code
				      redirectUris:
				        - https://imported.example.test/callback
				      scopes:
				        - openid
				      requirePkce: true
				      requireConsent: false
				      includeGroupsClaim: false
				      accessTokenTtlSeconds: 300
				      refreshTokenTtlSeconds: 3600
				      backchannelLogoutUri: https://imported.example.test/bcl
				  identityProviders:
				    - alias: imported-oidc
				      preset: oidc
				      displayName: Imported OIDC
				      enabled: true
				      clientId: imported-idp-client
				      clientSecret: imported-idp-secret
				      issuerUri: https://idp.imported.example.test
				      authorizationUri: https://idp.imported.example.test/authorize
				      tokenUri: https://idp.imported.example.test/token
				      userInfoUri: https://idp.imported.example.test/userinfo
				      jwkSetUri: https://idp.imported.example.test/jwks
				      scopes: openid email
				      autoCreateUsers: true
				  smtp:
				    enabled: true
				    providerType: SMTP
				    host: smtp.imported.example.test
				    port: 587
				    fromAddress: noreply@imported.example.test
				    fromName: Imported Mailer
				    starttlsEnabled: true
				    sslEnabled: false
				  webhooks:
				    - name: imported-webhook
				      targetUrl: https://hooks.imported.example.test/events
				      enabled: true
				      eventTypes:
				        - USER_CREATED
				""".formatted(slug);

		RealmImportSummary summary = this.realmImportService.importConfig(
				yaml, RealmExportFormat.YAML, RealmImportStrategy.CREATE_ONLY);
		this.importedRealmId = summary.realmId();

		assertThat(summary.realmId()).isNotNull();
		assertThat(encodeCalls.get()).isGreaterThan(0);
		assertThat(encodeSawTx.get()).isFalse();
		assertThat(outboundDnsCalls.get()).isGreaterThan(0);
		assertThat(outboundDnsSawTx.get()).isFalse();
		assertThat(webhookDnsCalls.get()).isGreaterThan(0);
		assertThat(webhookDnsSawTx.get()).isFalse();
	}

}
