package com.yigitucun.warden.cache;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.verifyNoInteractions;

@TestPropertySource(properties = {
		"warden.webhooks.enabled=false",
		"warden.oidc.backchannel-logout.enabled=false",
		"warden.cache.pg-notify.enabled=false"
})
class CacheHitConnectionCheckoutIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private RealmService realmService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private RealmForwardAuthService forwardAuthService;

	@Autowired
	private RealmBrandingService brandingService;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private RealmSmtpService smtpService;

	@Autowired
	private AttackProtectionSettingsService attackProtectionSettingsService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoSpyBean
	private PlatformTransactionManager transactionManager;

	private Realm acme;
	private OAuth2Client client;
	private IdentityProvider idp;

	@BeforeEach
	void setUp() {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		this.acme = this.realmService.create("cache-hit-" + suffix, "Cache Hit Realm");
		this.jwkKeyService.generateKey(this.acme.id());
		this.client = this.clientService.create(
				this.acme.id(),
				"cache-client",
				new OAuth2ClientSettings(
						"Cache Client",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("openid"),
						false,
						false,
						900,
						3600
				)
		).client();
		this.forwardAuthService.save(this.acme.id(), true, List.of("app.example.test"));
		this.brandingService.save(this.acme.id(), new RealmBrandingUpdate(
				"Cache Brand", null, null, null,
				"#2563eb", null, null, null, null, null, "md",
				null, null, null, null
		));
		this.idp = this.identityProviderService.create(
				this.acme.id(),
				IdentityProviderType.GITHUB,
				"GitHub",
				true,
				"gh-client",
				"gh-secret",
				"",
				true
		);
		this.smtpService.saveSettings(
				this.acme.id(), true, "smtp.cache.test", 587, null, null,
				"noreply@cache.test", "Cache", true, false);
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM realm_smtp_settings WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM realm_identity_providers WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM realm_branding WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM realm_forward_auth WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", this.acme.id()).update();
		this.realmService.findById(this.acme.id()).ifPresent(r -> this.realmService.delete(r.id()));
	}

	@Test
	void cacheHitsAcrossAllCachedServicesPerformZeroTransactionOrConnectionCheckouts() {
		// 1. Warm every cache with one initial miss each
		assertThat(this.realmService.findByName(this.acme.name())).isPresent();
		assertThat(this.jwkKeyService.getActiveSigningJwk(this.acme.id())).isNotNull();
		assertThat(this.jwkKeyService.getPublicJwkSet(this.acme.id()).getKeys()).hasSize(1);
		assertThat(this.clientService.findByClientId(this.acme.id(), this.client.clientId())).isPresent();
		assertThat(this.forwardAuthService.getOrDefaults(this.acme.id()).enabled()).isTrue();
		assertThat(this.brandingService.getOrDefaults(this.acme.id()).displayName()).isEqualTo("Cache Brand");
		assertThat(this.identityProviderService.findByAlias(this.acme.id(), this.idp.alias())).isPresent();
		assertThat(this.identityProviderService.findEnabledByRealm(this.acme.id())).hasSize(1);
		assertThat(this.smtpService.getOrDefaults(this.acme.id()).enabled()).isTrue();
		assertThat(this.attackProtectionSettingsService.getOrDefaults(this.acme.id())).isNotNull();
		assertThat(this.attackProtectionSettingsService.getAllowLists(this.acme.id())).isNotNull();

		// 2. Reset spy invocations: subsequent cache hits must NOT touch PlatformTransactionManager (0 HikariCP checkouts)
		clearInvocations(this.transactionManager);

		for (int i = 0; i < 5; i++) {
			assertThat(this.realmService.findByName(this.acme.name())).isPresent();
			assertThat(this.realmService.findById(this.acme.id())).isPresent();
			assertThat(this.jwkKeyService.getActiveSigningJwk(this.acme.id())).isNotNull();
			assertThat(this.jwkKeyService.getPublicJwkSet(this.acme.id()).getKeys()).hasSize(1);
			assertThat(this.clientService.findByClientId(this.acme.id(), this.client.clientId())).isPresent();
			assertThat(this.clientService.findById(this.acme.id(), this.client.id())).isPresent();
			assertThat(this.forwardAuthService.getOrDefaults(this.acme.id()).enabled()).isTrue();
			assertThat(this.forwardAuthService.findByRealmId(this.acme.id())).isPresent();
			assertThat(this.brandingService.getOrDefaults(this.acme.id()).displayName()).isEqualTo("Cache Brand");
			assertThat(this.brandingService.findByRealmId(this.acme.id())).isPresent();
			assertThat(this.identityProviderService.findByAlias(this.acme.id(), this.idp.alias())).isPresent();
			assertThat(this.identityProviderService.findById(this.acme.id(), this.idp.id())).isPresent();
			assertThat(this.identityProviderService.findEnabledByRealm(this.acme.id())).hasSize(1);
			assertThat(this.smtpService.getOrDefaults(this.acme.id()).enabled()).isTrue();
			assertThat(this.smtpService.findByRealmId(this.acme.id())).isPresent();
			assertThat(this.attackProtectionSettingsService.getOrDefaults(this.acme.id())).isNotNull();
			assertThat(this.attackProtectionSettingsService.getAllowLists(this.acme.id())).isNotNull();
		}

		verifyNoInteractions(this.transactionManager);
	}

	@Test
	void rolledBackOuterTransactionDoesNotEvictOrPolluteLocalCache() {
		// Warm cache with committed value
		assertThat(this.realmService.findByName(this.acme.name()))
				.isPresent()
				.get()
				.extracting(Realm::displayName)
				.isEqualTo("Cache Hit Realm");

		// Mutate inside an outer transaction that rolls back
		TransactionTemplate tx = new TransactionTemplate(this.transactionManager);
		tx.executeWithoutResult(status -> {
			Realm updatedInTx = this.realmService.update(this.acme.id(), "Uncommitted Display Name");
			assertThat(updatedInTx.displayName()).isEqualTo("Uncommitted Display Name");
			// Read-your-own-write inside the active write transaction sees uncommitted value
			assertThat(this.realmService.getById(this.acme.id()).displayName()).isEqualTo("Uncommitted Display Name");
			status.setRollbackOnly();
		});

		// After rollback, cache is still warm with committed value and hits without DB checkout
		clearInvocations(this.transactionManager);
		assertThat(this.realmService.findByName(this.acme.name()))
				.isPresent()
				.get()
				.extracting(Realm::displayName)
				.isEqualTo("Cache Hit Realm");
		verifyNoInteractions(this.transactionManager);

		// Committed update evicts local cache after commit and next read observes new value
		this.realmService.update(this.acme.id(), "Committed Display Name");
		assertThat(this.realmService.findByName(this.acme.name()))
				.isPresent()
				.get()
				.extracting(Realm::displayName)
				.isEqualTo("Committed Display Name");
	}

}
