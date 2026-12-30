package com.yigitucun.warden.maintenance.application;

import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import javax.sql.DataSource;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.jwk.application.LegacyV1CiphertextHelper;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.PlatformTransactionManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MasterKeyReencryptionIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private DataSource dataSource;

	@Autowired
	private PlatformTransactionManager transactionManager;

	@Autowired
	private CacheInvalidationService cacheInvalidationService;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	private Realm realmA;
	private Realm realmB;
	private User userA;
	private User userB;

	@BeforeEach
	void setUp() {
		this.realmA = this.realmService.create("reenc-a-" + UUID.randomUUID().toString().substring(0, 8), "Reenc A");
		this.realmB = this.realmService.create("reenc-b-" + UUID.randomUUID().toString().substring(0, 8), "Reenc B");
		this.userA = this.userService.create(this.realmA.id(), "alice", "alice@reenc-a.test", "Alice", "A");
		this.userB = this.userService.create(this.realmB.id(), "bob", "bob@reenc-b.test", "Bob", "B");
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : List.of(this.realmA, this.realmB)) {
			if (realm == null) {
				continue;
			}
			UUID id = realm.id();
			this.jdbcClient.sql("DELETE FROM webhook_deliveries WHERE realm_id = :id").param("id", id).update();
			this.jdbcClient.sql("DELETE FROM realm_webhooks WHERE realm_id = :id").param("id", id).update();
			this.jdbcClient.sql("DELETE FROM realm_identity_providers WHERE realm_id = :id").param("id", id).update();
			this.jdbcClient.sql("DELETE FROM user_totp_credentials WHERE realm_id = :id").param("id", id).update();
			this.jdbcClient.sql("DELETE FROM realm_smtp_settings WHERE realm_id = :id").param("id", id).update();
			this.jdbcClient.sql("DELETE FROM realm_attack_protection WHERE realm_id = :id").param("id", id).update();
			this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", id).update();
			this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", id).update();
			this.jdbcClient.sql("DELETE FROM users WHERE realm_id = :id").param("id", id).update();
			this.realmService.delete(id);
		}
	}

	@Test
	void reencryptsAllSixLongLivedTablesFromV1ToV2K1IdempotentlyThenRotatesToV2K2ReadableWithoutK1() {
		byte[] key1 = randomBytes(32);
		byte[] key2 = randomBytes(32);
		KeyEncryptionService k1Only = KeyEncryptionService.fromKeyring("k1", key1, Map.of());
		KeyEncryptionService k2WithK1 = KeyEncryptionService.fromKeyring("k2", key2, Map.of("k1", key1));
		KeyEncryptionService k2Only = KeyEncryptionService.fromKeyring("k2", key2, Map.of());

		// Seed legacy v1: ciphertexts across ALL 6 long-lived tables in both realms (also testing batchSize=1 pagination)
		SeededRecords a = seedAllSixTablesLegacyV1(this.realmA.id(), this.userA.id(), k1Only, "A", false);
		SeededRecords b = seedAllSixTablesLegacyV1(this.realmB.id(), this.userB.id(), k1Only, "B", true);

		// 1. Upgrade legacy v1: -> v2:k1: (using batchSize=1 to exercise multi-batch keyset pagination!)
		MasterKeyReencryptionService svcK1 = new MasterKeyReencryptionService(
				this.jdbcClient, k1Only, this.cacheInvalidationService, this.transactionManager, 1);

		MasterKeyReencryptionSummary pass1A = svcK1.reencryptRealm(this.realmA.id());
		assertThat(pass1A.activeKeyId()).isEqualTo("k1");
		assertThat(pass1A.jwkKeys().reencrypted()).isEqualTo(1);
		assertThat(pass1A.realmSmtpSettings().reencrypted()).isEqualTo(1);
		assertThat(pass1A.userTotpCredentials().reencrypted()).isEqualTo(1);
		assertThat(pass1A.realmIdentityProviders().reencrypted()).isEqualTo(1);
		assertThat(pass1A.realmWebhooks().reencrypted()).isEqualTo(1);
		assertThat(pass1A.realmAttackProtection().reencrypted()).isEqualTo(1);
		assertThat(pass1A.totalReencrypted()).isEqualTo(6);
		assertThat(pass1A.totalAlreadyCurrent()).isZero();
		assertThat(pass1A.totalSkippedConcurrent()).isZero();

		// Realm-scoped run left realmB untouched (still v1:)
		assertThat(readAllCiphertexts(b).allStartWith("v1:")).isTrue();
		// Realm A rows are all v2:k1:
		StoredCiphertexts afterPass1A = readAllCiphertexts(a);
		assertThat(afterPass1A.allStartWith("v2:k1:")).isTrue();

		// 2. Idempotent 2nd run on realmA -> 0 re-encrypted, 6 alreadyCurrent, ciphertexts unchanged
		MasterKeyReencryptionSummary pass2A = svcK1.reencryptRealm(this.realmA.id());
		assertThat(pass2A.totalScanned()).isEqualTo(6);
		assertThat(pass2A.totalReencrypted()).isZero();
		assertThat(pass2A.totalAlreadyCurrent()).isEqualTo(6);
		assertThat(readAllCiphertexts(a)).isEqualTo(afterPass1A);

		// Also upgrade realmB to v2:k1: via reencryptRealm
		MasterKeyReencryptionSummary pass1B = svcK1.reencryptRealm(this.realmB.id());
		assertThat(pass1B.totalReencrypted()).isEqualTo(6);
		assertThat(readAllCiphertexts(b).allStartWith("v2:k1:")).isTrue();

		// 3. Rotate active key to k2 with k1 in previous -> re-encrypt both realms from v2:k1: -> v2:k2:
		MasterKeyReencryptionService svcK2 = new MasterKeyReencryptionService(
				this.jdbcClient, k2WithK1, this.cacheInvalidationService, this.transactionManager, 1);

		MasterKeyReencryptionSummary rotateA = svcK2.reencryptRealm(this.realmA.id());
		MasterKeyReencryptionSummary rotateB = svcK2.reencryptRealm(this.realmB.id());
		assertThat(rotateA.totalReencrypted()).isEqualTo(6);
		assertThat(rotateB.totalReencrypted()).isEqualTo(6);

		StoredCiphertexts afterK2A = readAllCiphertexts(a);
		StoredCiphertexts afterK2B = readAllCiphertexts(b);
		assertThat(afterK2A.allStartWith("v2:k2:")).isTrue();
		assertThat(afterK2B.allStartWith("v2:k2:")).isTrue();

		// Idempotent 2nd run under k2 -> 0 re-encrypted
		assertThat(svcK2.reencryptRealm(this.realmA.id()).totalReencrypted()).isZero();
		assertThat(svcK2.reencryptRealm(this.realmB.id()).totalReencrypted()).isZero();

		// 4. Drop k1 completely (k2-only) -> every single secret across all 6 tables decrypts cleanly
		assertAllDecryptToOriginal(a, afterK2A, k2Only);
		assertAllDecryptToOriginal(b, afterK2B, k2Only);

		// Cross-realm AAD transplant MUST fail on re-encrypted v2:k2: rows
		assertThatThrownBy(() -> k2Only.decrypt(afterK2A.jwk(), EncryptionContext.jwkPrivateKey(this.realmB.id())))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");
		assertThatThrownBy(() -> k2Only.decrypt(afterK2A.totp(), EncryptionContext.totpSecret(this.realmA.id(), this.userB.id())))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("Failed to decrypt");
	}

	@Test
	void skipsRowLockedByConcurrentTransactionWithoutBlockingOrClobberingUpdate() throws Exception {
		byte[] key1 = randomBytes(32);
		byte[] key2 = randomBytes(32);
		KeyEncryptionService k1Only = KeyEncryptionService.fromKeyring("k1", key1, Map.of());
		KeyEncryptionService k2WithK1 = KeyEncryptionService.fromKeyring("k2", key2, Map.of("k1", key1));

		SeededRecords a = seedAllSixTablesLegacyV1(this.realmA.id(), this.userA.id(), k1Only, "LOCK", false);
		MasterKeyReencryptionService svcK2 = new MasterKeyReencryptionService(
				this.jdbcClient, k2WithK1, this.cacheInvalidationService, this.transactionManager, 10);

		String concurrentUpdatedSecret = k2WithK1.encrypt(
				"concurrent-admin-new-secret",
				EncryptionContext.webhookSecret(this.realmA.id(), a.webhookId())
		);

		try (Connection locker = this.dataSource.getConnection()) {
			locker.setAutoCommit(false);
			try (PreparedStatement ps = locker.prepareStatement(
					"UPDATE realm_webhooks SET secret_encrypted = ? WHERE realm_id = ? AND id = ?")) {
				ps.setString(1, concurrentUpdatedSecret);
				ps.setObject(2, this.realmA.id());
				ps.setObject(3, a.webhookId());
				assertThat(ps.executeUpdate()).isEqualTo(1);
			}

			// Re-encryption runs while locker holds row lock on realm_webhooks -> SKIP LOCKED avoids blocking
			// and skips the locked webhook row while still upgrading the other 5 tables!
			MasterKeyReencryptionSummary summary = svcK2.reencryptRealm(this.realmA.id());
			assertThat(summary.realmWebhooks().reencrypted()).isZero();
			assertThat(summary.realmWebhooks().skippedConcurrent()).isEqualTo(1);
			assertThat(summary.totalReencrypted()).isEqualTo(5);

			locker.commit();
		}

		// Concurrent update survived intact — never overwritten by re-encryption!
		String storedAfterCommit = this.jdbcClient.sql(
						"SELECT secret_encrypted FROM realm_webhooks WHERE realm_id = :realmId AND id = :id")
				.param("realmId", this.realmA.id())
				.param("id", a.webhookId())
				.query(String.class)
				.single();
		assertThat(storedAfterCommit).isEqualTo(concurrentUpdatedSecret);
		assertThat(k2WithK1.decrypt(storedAfterCommit, EncryptionContext.webhookSecret(this.realmA.id(), a.webhookId())))
				.isEqualTo("concurrent-admin-new-secret");
	}

	@Test
	void startupRunnerRespectsOptInFlag() {
		byte[] key1 = randomBytes(32);
		KeyEncryptionService k1Only = KeyEncryptionService.fromKeyring("k1", key1, Map.of());
		SeededRecords a = seedAllSixTablesLegacyV1(this.realmA.id(), this.userA.id(), k1Only, "RUN", false);

		MasterKeyReencryptionService svcK1 = new MasterKeyReencryptionService(
				this.jdbcClient, k1Only, this.cacheInvalidationService, this.transactionManager, 10);

		// Disabled by default -> no rows upgraded
		MasterKeyReencryptionStartupRunner disabledRunner = new MasterKeyReencryptionStartupRunner(svcK1, false);
		disabledRunner.run(new DefaultApplicationArguments());
		assertThat(readAllCiphertexts(a).allStartWith("v1:")).isTrue();

		// Enabled -> upgrades legacy v1: rows to v2:k1:
		MasterKeyReencryptionStartupRunner enabledRunner = new MasterKeyReencryptionStartupRunner(svcK1, true);
		enabledRunner.run(new DefaultApplicationArguments());
		assertThat(readAllCiphertexts(a).allStartWith("v2:k1:")).isTrue();
	}

	private SeededRecords seedAllSixTablesLegacyV1(
			UUID realmId,
			UUID userId,
			KeyEncryptionService k1Service,
			String tag,
			boolean useHttpApiKey
	) {
		Instant now = Instant.now();
		UUID jwkId = UUID.randomUUID();
		UUID idpId = UUID.randomUUID();
		UUID webhookId = UUID.randomUUID();

		String jwkPlain = "{\"kty\":\"RSA\",\"kid\":\"kid-" + tag + "\",\"d\":\"priv-" + tag + "\"}";
		String smtpPassPlain = useHttpApiKey ? null : "smtp-pass-" + tag;
		String smtpApiKeyPlain = useHttpApiKey ? "re_api_key_" + tag : null;
		String totpPlain = "JBSWY3DPEHPK3PXP" + tag;
		String idpSecretPlain = "idp-secret-" + tag;
		String webhookSecretPlain = "whsec_" + tag;
		String botSecretPlain = "turnstile-secret-" + tag;

		this.jdbcClient.sql("""
				INSERT INTO jwk_keys (id, realm_id, kid, algorithm, public_jwk, encrypted_private_jwk, active, created_at)
				VALUES (:id, :realmId, :kid, 'RS256', '{}', :enc, TRUE, :now)
				""")
				.param("id", jwkId)
				.param("realmId", realmId)
				.param("kid", "kid-" + tag)
				.param("enc", LegacyV1CiphertextHelper.encryptLegacyV1(k1Service, jwkPlain))
				.param("now", java.sql.Timestamp.from(now))
				.update();

		this.jdbcClient.sql("""
				INSERT INTO realm_smtp_settings (
					realm_id, enabled, provider_type, api_key_encrypted, host, port,
					username, encrypted_password, from_address, starttls_enabled, ssl_enabled, updated_at
				) VALUES (
					:realmId, TRUE, :providerType, :apiKeyEnc, :host, 587,
					:username, :passEnc, 'no-reply@example.test', TRUE, FALSE, :now
				)
				""")
				.param("realmId", realmId)
				.param("providerType", useHttpApiKey ? "RESEND" : "SMTP")
				.param("apiKeyEnc", smtpApiKeyPlain != null
						? LegacyV1CiphertextHelper.encryptLegacyV1(k1Service, smtpApiKeyPlain) : null, java.sql.Types.VARCHAR)
				.param("host", useHttpApiKey ? null : "smtp.example.test", java.sql.Types.VARCHAR)
				.param("username", useHttpApiKey ? null : "mailer", java.sql.Types.VARCHAR)
				.param("passEnc", smtpPassPlain != null
						? LegacyV1CiphertextHelper.encryptLegacyV1(k1Service, smtpPassPlain) : null, java.sql.Types.VARCHAR)
				.param("now", java.sql.Timestamp.from(now))
				.update();

		this.jdbcClient.sql("""
				INSERT INTO user_totp_credentials (user_id, realm_id, encrypted_secret, enabled, created_at)
				VALUES (:userId, :realmId, :enc, TRUE, :now)
				""")
				.param("userId", userId)
				.param("realmId", realmId)
				.param("enc", LegacyV1CiphertextHelper.encryptLegacyV1(k1Service, totpPlain))
				.param("now", java.sql.Timestamp.from(now))
				.update();

		this.jdbcClient.sql("""
				INSERT INTO realm_identity_providers (
					id, realm_id, provider_type, preset_key, protocol, alias, display_name,
					enabled, client_id, encrypted_client_secret,
					authorization_uri, token_uri, user_info_uri, scopes,
					user_id_attribute, email_attribute, name_attribute, auto_create_users,
					created_at, updated_at
				) VALUES (
					:id, :realmId, 'GITHUB', 'github', 'OAUTH2', :alias, 'GitHub',
					TRUE, 'gh-client', :enc,
					'https://github.com/login/oauth/authorize',
					'https://github.com/login/oauth/access_token',
					'https://api.github.com/user',
					'read:user user:email',
					'id', 'email', 'name', TRUE,
					:now, :now
				)
				""")
				.param("id", idpId)
				.param("realmId", realmId)
				.param("alias", "github-" + tag.toLowerCase(java.util.Locale.ROOT))
				.param("enc", LegacyV1CiphertextHelper.encryptLegacyV1(k1Service, idpSecretPlain))
				.param("now", java.sql.Timestamp.from(now))
				.update();

		this.jdbcClient.sql("""
				INSERT INTO realm_webhooks (
					id, realm_id, name, target_url, secret_encrypted, enabled, event_types, created_at, updated_at
				) VALUES (
					:id, :realmId, 'Audit Hook', 'https://hooks.example.test/events', :enc, TRUE, ARRAY['LOGIN_SUCCESS'], :now, :now
				)
				""")
				.param("id", webhookId)
				.param("realmId", realmId)
				.param("enc", LegacyV1CiphertextHelper.encryptLegacyV1(k1Service, webhookSecretPlain))
				.param("now", java.sql.Timestamp.from(now))
				.update();

		this.jdbcClient.sql("""
				UPDATE realm_attack_protection
				SET turnstile_enabled = TRUE,
				    turnstile_site_key = 'site-key',
				    turnstile_secret_key_encrypted = :enc
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.param("enc", LegacyV1CiphertextHelper.encryptLegacyV1(k1Service, botSecretPlain))
				.update();

		return new SeededRecords(
				realmId, userId, jwkId, idpId, webhookId,
				jwkPlain, smtpPassPlain, smtpApiKeyPlain, totpPlain, idpSecretPlain, webhookSecretPlain, botSecretPlain
		);
	}

	private StoredCiphertexts readAllCiphertexts(SeededRecords seed) {
		String jwk = this.jdbcClient.sql("SELECT encrypted_private_jwk FROM jwk_keys WHERE id = :id")
				.param("id", seed.jwkId()).query(String.class).single();
		Map<String, Object> smtp = this.jdbcClient.sql(
						"SELECT encrypted_password, api_key_encrypted FROM realm_smtp_settings WHERE realm_id = :realmId")
				.param("realmId", seed.realmId()).query().singleRow();
		String totp = this.jdbcClient.sql("SELECT encrypted_secret FROM user_totp_credentials WHERE user_id = :userId")
				.param("userId", seed.userId()).query(String.class).single();
		String idp = this.jdbcClient.sql("SELECT encrypted_client_secret FROM realm_identity_providers WHERE id = :id")
				.param("id", seed.idpId()).query(String.class).single();
		String webhook = this.jdbcClient.sql("SELECT secret_encrypted FROM realm_webhooks WHERE id = :id")
				.param("id", seed.webhookId()).query(String.class).single();
		String bot = this.jdbcClient.sql("SELECT turnstile_secret_key_encrypted FROM realm_attack_protection WHERE realm_id = :realmId")
				.param("realmId", seed.realmId()).query(String.class).single();
		return new StoredCiphertexts(
				jwk,
				(String) smtp.get("encrypted_password"),
				(String) smtp.get("api_key_encrypted"),
				totp,
				idp,
				webhook,
				bot
		);
	}

	private static void assertAllDecryptToOriginal(
			SeededRecords seed,
			StoredCiphertexts stored,
			KeyEncryptionService service
	) {
		assertThat(service.decrypt(stored.jwk(), EncryptionContext.jwkPrivateKey(seed.realmId())))
				.isEqualTo(seed.jwkPlain());
		if (seed.smtpPassPlain() != null) {
			assertThat(service.decrypt(stored.smtpPassword(), EncryptionContext.smtpPassword(seed.realmId())))
					.isEqualTo(seed.smtpPassPlain());
		}
		else {
			assertThat(stored.smtpPassword()).isNull();
		}
		if (seed.smtpApiKeyPlain() != null) {
			assertThat(service.decrypt(stored.smtpApiKey(), EncryptionContext.smtpApiKey(seed.realmId())))
					.isEqualTo(seed.smtpApiKeyPlain());
		}
		else {
			assertThat(stored.smtpApiKey()).isNull();
		}
		assertThat(service.decrypt(stored.totp(), EncryptionContext.totpSecret(seed.realmId(), seed.userId())))
				.isEqualTo(seed.totpPlain());
		assertThat(service.decrypt(stored.idp(), EncryptionContext.idpClientSecret(seed.realmId(), seed.idpId())))
				.isEqualTo(seed.idpSecretPlain());
		assertThat(service.decrypt(stored.webhook(), EncryptionContext.webhookSecret(seed.realmId(), seed.webhookId())))
				.isEqualTo(seed.webhookSecretPlain());
		assertThat(service.decrypt(stored.bot(), EncryptionContext.attackProtectionBotSecret(seed.realmId())))
				.isEqualTo(seed.botSecretPlain());
	}

	private static byte[] randomBytes(int length) {
		byte[] bytes = new byte[length];
		new SecureRandom().nextBytes(bytes);
		return bytes;
	}

	private record SeededRecords(
			UUID realmId,
			UUID userId,
			UUID jwkId,
			UUID idpId,
			UUID webhookId,
			String jwkPlain,
			String smtpPassPlain,
			String smtpApiKeyPlain,
			String totpPlain,
			String idpSecretPlain,
			String webhookSecretPlain,
			String botSecretPlain
	) {
	}

	private record StoredCiphertexts(
			String jwk,
			String smtpPassword,
			String smtpApiKey,
			String totp,
			String idp,
			String webhook,
			String bot
	) {

		boolean allStartWith(String prefix) {
			boolean smtpOk = (this.smtpPassword == null || this.smtpPassword.startsWith(prefix))
					&& (this.smtpApiKey == null || this.smtpApiKey.startsWith(prefix))
					&& (this.smtpPassword != null || this.smtpApiKey != null);
			return this.jwk.startsWith(prefix)
					&& smtpOk
					&& this.totp.startsWith(prefix)
					&& this.idp.startsWith(prefix)
					&& this.webhook.startsWith(prefix)
					&& this.bot.startsWith(prefix);
		}

	}

}
