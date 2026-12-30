package com.yigitucun.warden.maintenance.application;

import java.sql.Types;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.maintenance.application.MasterKeyReencryptionSummary.TableReencryptionSummary;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Idempotent, multi-node-safe, tenant-scoped batch re-encryption orchestrator for long-lived
 * encrypted tables.
 *
 * <p>Upgrades legacy {@code v1:} ciphertexts and older {@code v2:<oldKeyId>:} ciphertexts to
 * {@code v2:<activeKeyId>:} bound to each table's immutable {@link EncryptionContext} AAD.
 *
 * <p>Concurrency &amp; safety properties:
 * <ul>
 *   <li>Reads rows via keyset pagination in short read-only transactions.</li>
 *   <li>Performs AES-GCM decrypt/re-encrypt strictly outside database write transactions.</li>
 *   <li>Commits each batch update in a short write transaction using {@code FOR UPDATE SKIP LOCKED}
 *       plus atomic compare-and-swap on the previous ciphertext value and explicit
 *       {@code AND realm_id = :realmId} tenant scoping so concurrent updates are never clobbered.</li>
 *   <li>Publishes cache invalidations for affected realms via {@link CacheInvalidationService}
 *       so multi-node Caffeine caches storing encrypted records refresh immediately.</li>
 * </ul>
 *
 * <p>Ephemeral {@code oauth2_authorizations} rows are intentionally excluded and rely on TTL
 * expiry plus lazy re-encryption on write.
 */
@Service
public class MasterKeyReencryptionService {

	private static final Logger log = LoggerFactory.getLogger(MasterKeyReencryptionService.class);
	private static final int DEFAULT_BATCH_SIZE = 100;

	private final JdbcClient jdbcClient;
	private final KeyEncryptionService keyEncryptionService;
	private final CacheInvalidationService cacheInvalidationService;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;
	private final int batchSize;

	@Autowired
	public MasterKeyReencryptionService(
			JdbcClient jdbcClient,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService,
			PlatformTransactionManager transactionManager
	) {
		this(jdbcClient, keyEncryptionService, cacheInvalidationService, transactionManager, DEFAULT_BATCH_SIZE);
	}

	public MasterKeyReencryptionService(
			JdbcClient jdbcClient,
			KeyEncryptionService keyEncryptionService,
			CacheInvalidationService cacheInvalidationService,
			@Nullable PlatformTransactionManager transactionManager,
			int batchSize
	) {
		if (batchSize < 1) {
			throw new IllegalArgumentException("Re-encryption batch size must be at least 1");
		}
		this.jdbcClient = jdbcClient;
		this.keyEncryptionService = keyEncryptionService;
		this.cacheInvalidationService = cacheInvalidationService != null
				? cacheInvalidationService
				: CacheInvalidationService.noop();
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
		this.batchSize = batchSize;
	}

	/**
	 * Re-encrypts all outdated ciphertexts across all realms for the 6 long-lived tables.
	 */
	public MasterKeyReencryptionSummary reencryptAll() {
		return executeReencryption(null);
	}

	/**
	 * Re-encrypts all outdated ciphertexts for a single realm across the 6 long-lived tables.
	 */
	public MasterKeyReencryptionSummary reencryptRealm(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		return executeReencryption(realmId);
	}

	private MasterKeyReencryptionSummary executeReencryption(@Nullable UUID scopeRealmId) {
		TableReencryptionSummary jwkKeys = reencryptJwkKeys(scopeRealmId);
		TableReencryptionSummary smtpSettings = reencryptRealmSmtpSettings(scopeRealmId);
		TableReencryptionSummary totpCredentials = reencryptUserTotpCredentials(scopeRealmId);
		TableReencryptionSummary identityProviders = reencryptRealmIdentityProviders(scopeRealmId);
		TableReencryptionSummary webhooks = reencryptRealmWebhooks(scopeRealmId);
		TableReencryptionSummary attackProtection = reencryptRealmAttackProtection(scopeRealmId);

		MasterKeyReencryptionSummary summary = new MasterKeyReencryptionSummary(
				this.keyEncryptionService.activeKeyId(),
				jwkKeys,
				smtpSettings,
				totpCredentials,
				identityProviders,
				webhooks,
				attackProtection
		);

		log.info(
				"Master key re-encryption completed (activeKeyId={}, scopeRealmId={}, scanned={}, reencrypted={}, "
						+ "alreadyCurrent={}, skippedConcurrent={}, "
						+ "jwk_keys={}/{}/{}, realm_smtp_settings={}/{}/{}, user_totp_credentials={}/{}/{}, "
						+ "realm_identity_providers={}/{}/{}, realm_webhooks={}/{}/{}, realm_attack_protection={}/{}/{})",
				summary.activeKeyId(),
				scopeRealmId != null ? scopeRealmId : "ALL",
				summary.totalScanned(),
				summary.totalReencrypted(),
				summary.totalAlreadyCurrent(),
				summary.totalSkippedConcurrent(),
				jwkKeys.scanned(), jwkKeys.reencrypted(), jwkKeys.alreadyCurrent(),
				smtpSettings.scanned(), smtpSettings.reencrypted(), smtpSettings.alreadyCurrent(),
				totpCredentials.scanned(), totpCredentials.reencrypted(), totpCredentials.alreadyCurrent(),
				identityProviders.scanned(), identityProviders.reencrypted(), identityProviders.alreadyCurrent(),
				webhooks.scanned(), webhooks.reencrypted(), webhooks.alreadyCurrent(),
				attackProtection.scanned(), attackProtection.reencrypted(), attackProtection.alreadyCurrent()
		);
		return summary;
	}

	private TableReencryptionSummary reencryptJwkKeys(@Nullable UUID scopeRealmId) {
		long scanned = 0;
		long reencrypted = 0;
		long alreadyCurrent = 0;
		long skippedConcurrent = 0;
		UUID lastId = null;

		while (true) {
			UUID cursor = lastId;
			List<SingleColumnRow> batch = this.readTx.execute(status -> fetchJwkKeysBatch(scopeRealmId, cursor));
			if (batch == null || batch.isEmpty()) {
				break;
			}
			lastId = batch.getLast().pk();

			List<SingleColumnUpdate> updates = new ArrayList<>();
			for (SingleColumnRow row : batch) {
				scanned++;
				if (!this.keyEncryptionService.needsReencryption(row.ciphertext())) {
					alreadyCurrent++;
					continue;
				}
				EncryptionContext context = EncryptionContext.jwkPrivateKey(row.realmId());
				String plaintext = this.keyEncryptionService.decrypt(row.ciphertext(), context);
				String upgraded = this.keyEncryptionService.encrypt(plaintext, context);
				updates.add(new SingleColumnUpdate(row.pk(), row.realmId(), row.ciphertext(), upgraded, null));
			}

			if (!updates.isEmpty()) {
				BatchOutcome outcome = this.writeTx.execute(status -> applyJwkKeyUpdates(updates));
				if (outcome != null) {
					reencrypted += outcome.reencrypted();
					skippedConcurrent += outcome.skippedConcurrent();
				}
			}

			if (batch.size() < this.batchSize) {
				break;
			}
		}

		return new TableReencryptionSummary("jwk_keys", scanned, reencrypted, alreadyCurrent, skippedConcurrent);
	}

	private List<SingleColumnRow> fetchJwkKeysBatch(@Nullable UUID scopeRealmId, @Nullable UUID lastId) {
		if (scopeRealmId != null && lastId != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, encrypted_private_jwk
					FROM jwk_keys
					WHERE realm_id = :realmId AND id > :lastId
					ORDER BY id ASC
					LIMIT :batchSize
					""")
					.param("realmId", scopeRealmId)
					.param("lastId", lastId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> new SingleColumnRow(
							rs.getObject("id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getString("encrypted_private_jwk"),
							null
					))
					.list();
		}
		if (scopeRealmId != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, encrypted_private_jwk
					FROM jwk_keys
					WHERE realm_id = :realmId
					ORDER BY id ASC
					LIMIT :batchSize
					""")
					.param("realmId", scopeRealmId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> new SingleColumnRow(
							rs.getObject("id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getString("encrypted_private_jwk"),
							null
					))
					.list();
		}
		if (lastId != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, encrypted_private_jwk
					FROM jwk_keys
					WHERE id > :lastId
					ORDER BY id ASC
					LIMIT :batchSize
					""")
					.param("lastId", lastId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> new SingleColumnRow(
							rs.getObject("id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getString("encrypted_private_jwk"),
							null
					))
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, encrypted_private_jwk
				FROM jwk_keys
				ORDER BY id ASC
				LIMIT :batchSize
				""")
				.param("batchSize", this.batchSize)
				.query((rs, rowNum) -> new SingleColumnRow(
						rs.getObject("id", UUID.class),
						rs.getObject("realm_id", UUID.class),
						rs.getString("encrypted_private_jwk"),
						null
				))
				.list();
	}

	private BatchOutcome applyJwkKeyUpdates(List<SingleColumnUpdate> updates) {
		long reencrypted = 0;
		long skippedConcurrent = 0;
		Set<UUID> affectedRealms = new LinkedHashSet<>();
		for (SingleColumnUpdate update : updates) {
			int rows = this.jdbcClient.sql("""
					UPDATE jwk_keys
					SET encrypted_private_jwk = :newValue
					WHERE id IN (
						SELECT id FROM jwk_keys
						WHERE id = :id
						  AND realm_id = :realmId
						  AND encrypted_private_jwk = :oldValue
						FOR UPDATE SKIP LOCKED
					)
					AND realm_id = :realmId
					""")
					.param("newValue", update.newCiphertext())
					.param("id", update.pk())
					.param("realmId", update.realmId())
					.param("oldValue", update.oldCiphertext())
					.update();
			if (rows > 0) {
				reencrypted++;
				affectedRealms.add(update.realmId());
			}
			else {
				skippedConcurrent++;
			}
		}
		for (UUID realmId : affectedRealms) {
			this.cacheInvalidationService.publishAndInvalidateLocal(CacheInvalidationService.CACHE_JWK, realmId.toString());
		}
		return new BatchOutcome(reencrypted, skippedConcurrent);
	}

	private TableReencryptionSummary reencryptRealmSmtpSettings(@Nullable UUID scopeRealmId) {
		long scanned = 0;
		long reencrypted = 0;
		long alreadyCurrent = 0;
		long skippedConcurrent = 0;
		UUID lastRealmId = null;

		while (true) {
			UUID cursor = lastRealmId;
			List<SmtpRow> batch = this.readTx.execute(status -> fetchSmtpBatch(scopeRealmId, cursor));
			if (batch == null || batch.isEmpty()) {
				break;
			}
			lastRealmId = batch.getLast().realmId();

			List<SmtpUpdate> updates = new ArrayList<>();
			for (SmtpRow row : batch) {
				scanned++;
				boolean passwordNeedsUpgrade = this.keyEncryptionService.needsReencryption(row.encryptedPassword());
				boolean apiKeyNeedsUpgrade = this.keyEncryptionService.needsReencryption(row.apiKeyEncrypted());
				if (!passwordNeedsUpgrade && !apiKeyNeedsUpgrade) {
					alreadyCurrent++;
					continue;
				}
				String newPassword = row.encryptedPassword();
				if (passwordNeedsUpgrade) {
					EncryptionContext ctx = EncryptionContext.smtpPassword(row.realmId());
					String plain = this.keyEncryptionService.decrypt(row.encryptedPassword(), ctx);
					newPassword = this.keyEncryptionService.encrypt(plain, ctx);
				}
				String newApiKey = row.apiKeyEncrypted();
				if (apiKeyNeedsUpgrade) {
					EncryptionContext ctx = EncryptionContext.smtpApiKey(row.realmId());
					String plain = this.keyEncryptionService.decrypt(row.apiKeyEncrypted(), ctx);
					newApiKey = this.keyEncryptionService.encrypt(plain, ctx);
				}
				updates.add(new SmtpUpdate(
						row.realmId(),
						row.encryptedPassword(),
						newPassword,
						row.apiKeyEncrypted(),
						newApiKey
				));
			}

			if (!updates.isEmpty()) {
				BatchOutcome outcome = this.writeTx.execute(status -> applySmtpUpdates(updates));
				if (outcome != null) {
					reencrypted += outcome.reencrypted();
					skippedConcurrent += outcome.skippedConcurrent();
				}
			}

			if (batch.size() < this.batchSize) {
				break;
			}
		}

		return new TableReencryptionSummary("realm_smtp_settings", scanned, reencrypted, alreadyCurrent, skippedConcurrent);
	}

	private List<SmtpRow> fetchSmtpBatch(@Nullable UUID scopeRealmId, @Nullable UUID lastRealmId) {
		if (scopeRealmId != null) {
			if (lastRealmId != null) {
				return List.of();
			}
			return this.jdbcClient.sql("""
					SELECT realm_id, encrypted_password, api_key_encrypted
					FROM realm_smtp_settings
					WHERE realm_id = :realmId
					  AND (encrypted_password IS NOT NULL OR api_key_encrypted IS NOT NULL)
					""")
					.param("realmId", scopeRealmId)
					.query((rs, rowNum) -> new SmtpRow(
							rs.getObject("realm_id", UUID.class),
							rs.getString("encrypted_password"),
							rs.getString("api_key_encrypted")
					))
					.list();
		}
		if (lastRealmId != null) {
			return this.jdbcClient.sql("""
					SELECT realm_id, encrypted_password, api_key_encrypted
					FROM realm_smtp_settings
					WHERE realm_id > :lastRealmId
					  AND (encrypted_password IS NOT NULL OR api_key_encrypted IS NOT NULL)
					ORDER BY realm_id ASC
					LIMIT :batchSize
					""")
					.param("lastRealmId", lastRealmId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> new SmtpRow(
							rs.getObject("realm_id", UUID.class),
							rs.getString("encrypted_password"),
							rs.getString("api_key_encrypted")
					))
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT realm_id, encrypted_password, api_key_encrypted
				FROM realm_smtp_settings
				WHERE encrypted_password IS NOT NULL OR api_key_encrypted IS NOT NULL
				ORDER BY realm_id ASC
				LIMIT :batchSize
				""")
				.param("batchSize", this.batchSize)
				.query((rs, rowNum) -> new SmtpRow(
						rs.getObject("realm_id", UUID.class),
						rs.getString("encrypted_password"),
						rs.getString("api_key_encrypted")
				))
				.list();
	}

	private BatchOutcome applySmtpUpdates(List<SmtpUpdate> updates) {
		long reencrypted = 0;
		long skippedConcurrent = 0;
		Set<UUID> affectedRealms = new LinkedHashSet<>();
		for (SmtpUpdate update : updates) {
			int rows = this.jdbcClient.sql("""
					UPDATE realm_smtp_settings
					SET encrypted_password = :newPassword,
					    api_key_encrypted = :newApiKey
					WHERE realm_id IN (
						SELECT realm_id FROM realm_smtp_settings
						WHERE realm_id = :realmId
						  AND encrypted_password IS NOT DISTINCT FROM :oldPassword
						  AND api_key_encrypted IS NOT DISTINCT FROM :oldApiKey
						FOR UPDATE SKIP LOCKED
					)
					AND realm_id = :realmId
					""")
					.param("newPassword", update.newPassword(), Types.VARCHAR)
					.param("newApiKey", update.newApiKey(), Types.VARCHAR)
					.param("realmId", update.realmId())
					.param("oldPassword", update.oldPassword(), Types.VARCHAR)
					.param("oldApiKey", update.oldApiKey(), Types.VARCHAR)
					.update();
			if (rows > 0) {
				reencrypted++;
				affectedRealms.add(update.realmId());
			}
			else {
				skippedConcurrent++;
			}
		}
		for (UUID realmId : affectedRealms) {
			this.cacheInvalidationService.publishAndInvalidateLocal(
					CacheInvalidationService.CACHE_REALM_SMTP,
					realmId.toString()
			);
		}
		return new BatchOutcome(reencrypted, skippedConcurrent);
	}

	private TableReencryptionSummary reencryptUserTotpCredentials(@Nullable UUID scopeRealmId) {
		long scanned = 0;
		long reencrypted = 0;
		long alreadyCurrent = 0;
		long skippedConcurrent = 0;
		UUID lastUserId = null;

		while (true) {
			UUID cursor = lastUserId;
			List<SingleColumnRow> batch = this.readTx.execute(status -> fetchTotpBatch(scopeRealmId, cursor));
			if (batch == null || batch.isEmpty()) {
				break;
			}
			lastUserId = batch.getLast().pk();

			List<SingleColumnUpdate> updates = new ArrayList<>();
			for (SingleColumnRow row : batch) {
				scanned++;
				if (!this.keyEncryptionService.needsReencryption(row.ciphertext())) {
					alreadyCurrent++;
					continue;
				}
				EncryptionContext context = EncryptionContext.totpSecret(row.realmId(), row.pk());
				String plaintext = this.keyEncryptionService.decrypt(row.ciphertext(), context);
				String upgraded = this.keyEncryptionService.encrypt(plaintext, context);
				updates.add(new SingleColumnUpdate(row.pk(), row.realmId(), row.ciphertext(), upgraded, null));
			}

			if (!updates.isEmpty()) {
				BatchOutcome outcome = this.writeTx.execute(status -> applyTotpUpdates(updates));
				if (outcome != null) {
					reencrypted += outcome.reencrypted();
					skippedConcurrent += outcome.skippedConcurrent();
				}
			}

			if (batch.size() < this.batchSize) {
				break;
			}
		}

		return new TableReencryptionSummary("user_totp_credentials", scanned, reencrypted, alreadyCurrent, skippedConcurrent);
	}

	private List<SingleColumnRow> fetchTotpBatch(@Nullable UUID scopeRealmId, @Nullable UUID lastUserId) {
		if (scopeRealmId != null && lastUserId != null) {
			return this.jdbcClient.sql("""
					SELECT user_id, realm_id, encrypted_secret
					FROM user_totp_credentials
					WHERE realm_id = :realmId AND user_id > :lastUserId
					ORDER BY user_id ASC
					LIMIT :batchSize
					""")
					.param("realmId", scopeRealmId)
					.param("lastUserId", lastUserId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> new SingleColumnRow(
							rs.getObject("user_id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getString("encrypted_secret"),
							null
					))
					.list();
		}
		if (scopeRealmId != null) {
			return this.jdbcClient.sql("""
					SELECT user_id, realm_id, encrypted_secret
					FROM user_totp_credentials
					WHERE realm_id = :realmId
					ORDER BY user_id ASC
					LIMIT :batchSize
					""")
					.param("realmId", scopeRealmId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> new SingleColumnRow(
							rs.getObject("user_id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getString("encrypted_secret"),
							null
					))
					.list();
		}
		if (lastUserId != null) {
			return this.jdbcClient.sql("""
					SELECT user_id, realm_id, encrypted_secret
					FROM user_totp_credentials
					WHERE user_id > :lastUserId
					ORDER BY user_id ASC
					LIMIT :batchSize
					""")
					.param("lastUserId", lastUserId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> new SingleColumnRow(
							rs.getObject("user_id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getString("encrypted_secret"),
							null
					))
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT user_id, realm_id, encrypted_secret
				FROM user_totp_credentials
				ORDER BY user_id ASC
				LIMIT :batchSize
				""")
				.param("batchSize", this.batchSize)
				.query((rs, rowNum) -> new SingleColumnRow(
						rs.getObject("user_id", UUID.class),
						rs.getObject("realm_id", UUID.class),
						rs.getString("encrypted_secret"),
						null
				))
				.list();
	}

	private BatchOutcome applyTotpUpdates(List<SingleColumnUpdate> updates) {
		long reencrypted = 0;
		long skippedConcurrent = 0;
		for (SingleColumnUpdate update : updates) {
			int rows = this.jdbcClient.sql("""
					UPDATE user_totp_credentials
					SET encrypted_secret = :newValue
					WHERE user_id IN (
						SELECT user_id FROM user_totp_credentials
						WHERE user_id = :userId
						  AND realm_id = :realmId
						  AND encrypted_secret = :oldValue
						FOR UPDATE SKIP LOCKED
					)
					AND realm_id = :realmId
					""")
					.param("newValue", update.newCiphertext())
					.param("userId", update.pk())
					.param("realmId", update.realmId())
					.param("oldValue", update.oldCiphertext())
					.update();
			if (rows > 0) {
				reencrypted++;
			}
			else {
				skippedConcurrent++;
			}
		}
		return new BatchOutcome(reencrypted, skippedConcurrent);
	}

	private TableReencryptionSummary reencryptRealmIdentityProviders(@Nullable UUID scopeRealmId) {
		long scanned = 0;
		long reencrypted = 0;
		long alreadyCurrent = 0;
		long skippedConcurrent = 0;
		UUID lastId = null;

		while (true) {
			UUID cursor = lastId;
			List<SingleColumnRow> batch = this.readTx.execute(status -> fetchIdpBatch(scopeRealmId, cursor));
			if (batch == null || batch.isEmpty()) {
				break;
			}
			lastId = batch.getLast().pk();

			List<SingleColumnUpdate> updates = new ArrayList<>();
			for (SingleColumnRow row : batch) {
				scanned++;
				if (!this.keyEncryptionService.needsReencryption(row.ciphertext())) {
					alreadyCurrent++;
					continue;
				}
				EncryptionContext context = EncryptionContext.idpClientSecret(row.realmId(), row.pk());
				String plaintext = this.keyEncryptionService.decrypt(row.ciphertext(), context);
				String upgraded = this.keyEncryptionService.encrypt(plaintext, context);
				updates.add(new SingleColumnUpdate(row.pk(), row.realmId(), row.ciphertext(), upgraded, row.cacheKey()));
			}

			if (!updates.isEmpty()) {
				BatchOutcome outcome = this.writeTx.execute(status -> applyIdpUpdates(updates));
				if (outcome != null) {
					reencrypted += outcome.reencrypted();
					skippedConcurrent += outcome.skippedConcurrent();
				}
			}

			if (batch.size() < this.batchSize) {
				break;
			}
		}

		return new TableReencryptionSummary(
				"realm_identity_providers", scanned, reencrypted, alreadyCurrent, skippedConcurrent);
	}

	private List<SingleColumnRow> fetchIdpBatch(@Nullable UUID scopeRealmId, @Nullable UUID lastId) {
		if (scopeRealmId != null && lastId != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, alias, encrypted_client_secret
					FROM realm_identity_providers
					WHERE realm_id = :realmId AND id > :lastId
					ORDER BY id ASC
					LIMIT :batchSize
					""")
					.param("realmId", scopeRealmId)
					.param("lastId", lastId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> {
						UUID id = rs.getObject("id", UUID.class);
						UUID realmId = rs.getObject("realm_id", UUID.class);
						String alias = rs.getString("alias");
						return new SingleColumnRow(
								id, realmId, rs.getString("encrypted_client_secret"),
								realmId + "/" + id + "/" + alias
						);
					})
					.list();
		}
		if (scopeRealmId != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, alias, encrypted_client_secret
					FROM realm_identity_providers
					WHERE realm_id = :realmId
					ORDER BY id ASC
					LIMIT :batchSize
					""")
					.param("realmId", scopeRealmId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> {
						UUID id = rs.getObject("id", UUID.class);
						UUID realmId = rs.getObject("realm_id", UUID.class);
						String alias = rs.getString("alias");
						return new SingleColumnRow(
								id, realmId, rs.getString("encrypted_client_secret"),
								realmId + "/" + id + "/" + alias
						);
					})
					.list();
		}
		if (lastId != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, alias, encrypted_client_secret
					FROM realm_identity_providers
					WHERE id > :lastId
					ORDER BY id ASC
					LIMIT :batchSize
					""")
					.param("lastId", lastId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> {
						UUID id = rs.getObject("id", UUID.class);
						UUID realmId = rs.getObject("realm_id", UUID.class);
						String alias = rs.getString("alias");
						return new SingleColumnRow(
								id, realmId, rs.getString("encrypted_client_secret"),
								realmId + "/" + id + "/" + alias
						);
					})
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, alias, encrypted_client_secret
				FROM realm_identity_providers
				ORDER BY id ASC
				LIMIT :batchSize
				""")
				.param("batchSize", this.batchSize)
				.query((rs, rowNum) -> {
					UUID id = rs.getObject("id", UUID.class);
					UUID realmId = rs.getObject("realm_id", UUID.class);
					String alias = rs.getString("alias");
					return new SingleColumnRow(
							id, realmId, rs.getString("encrypted_client_secret"),
							realmId + "/" + id + "/" + alias
					);
				})
				.list();
	}

	private BatchOutcome applyIdpUpdates(List<SingleColumnUpdate> updates) {
		long reencrypted = 0;
		long skippedConcurrent = 0;
		Set<String> affectedKeys = new LinkedHashSet<>();
		for (SingleColumnUpdate update : updates) {
			int rows = this.jdbcClient.sql("""
					UPDATE realm_identity_providers
					SET encrypted_client_secret = :newValue
					WHERE id IN (
						SELECT id FROM realm_identity_providers
						WHERE id = :id
						  AND realm_id = :realmId
						  AND encrypted_client_secret = :oldValue
						FOR UPDATE SKIP LOCKED
					)
					AND realm_id = :realmId
					""")
					.param("newValue", update.newCiphertext())
					.param("id", update.pk())
					.param("realmId", update.realmId())
					.param("oldValue", update.oldCiphertext())
					.update();
			if (rows > 0) {
				reencrypted++;
				if (update.cacheKey() != null) {
					affectedKeys.add(update.cacheKey());
				}
			}
			else {
				skippedConcurrent++;
			}
		}
		for (String cacheKey : affectedKeys) {
			this.cacheInvalidationService.publishAndInvalidateLocal(CacheInvalidationService.CACHE_IDP, cacheKey);
		}
		return new BatchOutcome(reencrypted, skippedConcurrent);
	}

	private TableReencryptionSummary reencryptRealmWebhooks(@Nullable UUID scopeRealmId) {
		long scanned = 0;
		long reencrypted = 0;
		long alreadyCurrent = 0;
		long skippedConcurrent = 0;
		UUID lastId = null;

		while (true) {
			UUID cursor = lastId;
			List<SingleColumnRow> batch = this.readTx.execute(status -> fetchWebhooksBatch(scopeRealmId, cursor));
			if (batch == null || batch.isEmpty()) {
				break;
			}
			lastId = batch.getLast().pk();

			List<SingleColumnUpdate> updates = new ArrayList<>();
			for (SingleColumnRow row : batch) {
				scanned++;
				if (!this.keyEncryptionService.needsReencryption(row.ciphertext())) {
					alreadyCurrent++;
					continue;
				}
				EncryptionContext context = EncryptionContext.webhookSecret(row.realmId(), row.pk());
				String plaintext = this.keyEncryptionService.decrypt(row.ciphertext(), context);
				String upgraded = this.keyEncryptionService.encrypt(plaintext, context);
				updates.add(new SingleColumnUpdate(row.pk(), row.realmId(), row.ciphertext(), upgraded, null));
			}

			if (!updates.isEmpty()) {
				BatchOutcome outcome = this.writeTx.execute(status -> applyWebhookUpdates(updates));
				if (outcome != null) {
					reencrypted += outcome.reencrypted();
					skippedConcurrent += outcome.skippedConcurrent();
				}
			}

			if (batch.size() < this.batchSize) {
				break;
			}
		}

		return new TableReencryptionSummary("realm_webhooks", scanned, reencrypted, alreadyCurrent, skippedConcurrent);
	}

	private List<SingleColumnRow> fetchWebhooksBatch(@Nullable UUID scopeRealmId, @Nullable UUID lastId) {
		if (scopeRealmId != null && lastId != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, secret_encrypted
					FROM realm_webhooks
					WHERE realm_id = :realmId AND id > :lastId
					ORDER BY id ASC
					LIMIT :batchSize
					""")
					.param("realmId", scopeRealmId)
					.param("lastId", lastId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> new SingleColumnRow(
							rs.getObject("id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getString("secret_encrypted"),
							null
					))
					.list();
		}
		if (scopeRealmId != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, secret_encrypted
					FROM realm_webhooks
					WHERE realm_id = :realmId
					ORDER BY id ASC
					LIMIT :batchSize
					""")
					.param("realmId", scopeRealmId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> new SingleColumnRow(
							rs.getObject("id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getString("secret_encrypted"),
							null
					))
					.list();
		}
		if (lastId != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, secret_encrypted
					FROM realm_webhooks
					WHERE id > :lastId
					ORDER BY id ASC
					LIMIT :batchSize
					""")
					.param("lastId", lastId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> new SingleColumnRow(
							rs.getObject("id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getString("secret_encrypted"),
							null
					))
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, secret_encrypted
				FROM realm_webhooks
				ORDER BY id ASC
				LIMIT :batchSize
				""")
				.param("batchSize", this.batchSize)
				.query((rs, rowNum) -> new SingleColumnRow(
						rs.getObject("id", UUID.class),
						rs.getObject("realm_id", UUID.class),
						rs.getString("secret_encrypted"),
						null
				))
				.list();
	}

	private BatchOutcome applyWebhookUpdates(List<SingleColumnUpdate> updates) {
		long reencrypted = 0;
		long skippedConcurrent = 0;
		Set<UUID> affectedRealms = new LinkedHashSet<>();
		for (SingleColumnUpdate update : updates) {
			int rows = this.jdbcClient.sql("""
					UPDATE realm_webhooks
					SET secret_encrypted = :newValue
					WHERE id IN (
						SELECT id FROM realm_webhooks
						WHERE id = :id
						  AND realm_id = :realmId
						  AND secret_encrypted = :oldValue
						FOR UPDATE SKIP LOCKED
					)
					AND realm_id = :realmId
					""")
					.param("newValue", update.newCiphertext())
					.param("id", update.pk())
					.param("realmId", update.realmId())
					.param("oldValue", update.oldCiphertext())
					.update();
			if (rows > 0) {
				reencrypted++;
				affectedRealms.add(update.realmId());
			}
			else {
				skippedConcurrent++;
			}
		}
		for (UUID realmId : affectedRealms) {
			this.cacheInvalidationService.publishAndInvalidateLocal(
					CacheInvalidationService.CACHE_REALM_WEBHOOK,
					realmId.toString()
			);
		}
		return new BatchOutcome(reencrypted, skippedConcurrent);
	}

	private TableReencryptionSummary reencryptRealmAttackProtection(@Nullable UUID scopeRealmId) {
		long scanned = 0;
		long reencrypted = 0;
		long alreadyCurrent = 0;
		long skippedConcurrent = 0;
		UUID lastRealmId = null;

		while (true) {
			UUID cursor = lastRealmId;
			List<SingleColumnRow> batch = this.readTx.execute(status -> fetchAttackProtectionBatch(scopeRealmId, cursor));
			if (batch == null || batch.isEmpty()) {
				break;
			}
			lastRealmId = batch.getLast().realmId();

			List<SingleColumnUpdate> updates = new ArrayList<>();
			for (SingleColumnRow row : batch) {
				scanned++;
				if (!this.keyEncryptionService.needsReencryption(row.ciphertext())) {
					alreadyCurrent++;
					continue;
				}
				EncryptionContext context = EncryptionContext.attackProtectionBotSecret(row.realmId());
				String plaintext = this.keyEncryptionService.decrypt(row.ciphertext(), context);
				String upgraded = this.keyEncryptionService.encrypt(plaintext, context);
				updates.add(new SingleColumnUpdate(row.pk(), row.realmId(), row.ciphertext(), upgraded, null));
			}

			if (!updates.isEmpty()) {
				BatchOutcome outcome = this.writeTx.execute(status -> applyAttackProtectionUpdates(updates));
				if (outcome != null) {
					reencrypted += outcome.reencrypted();
					skippedConcurrent += outcome.skippedConcurrent();
				}
			}

			if (batch.size() < this.batchSize) {
				break;
			}
		}

		return new TableReencryptionSummary(
				"realm_attack_protection", scanned, reencrypted, alreadyCurrent, skippedConcurrent);
	}

	private List<SingleColumnRow> fetchAttackProtectionBatch(@Nullable UUID scopeRealmId, @Nullable UUID lastRealmId) {
		if (scopeRealmId != null) {
			if (lastRealmId != null) {
				return List.of();
			}
			return this.jdbcClient.sql("""
					SELECT realm_id, turnstile_secret_key_encrypted
					FROM realm_attack_protection
					WHERE realm_id = :realmId
					  AND turnstile_secret_key_encrypted IS NOT NULL
					""")
					.param("realmId", scopeRealmId)
					.query((rs, rowNum) -> {
						UUID realmId = rs.getObject("realm_id", UUID.class);
						return new SingleColumnRow(realmId, realmId, rs.getString("turnstile_secret_key_encrypted"), null);
					})
					.list();
		}
		if (lastRealmId != null) {
			return this.jdbcClient.sql("""
					SELECT realm_id, turnstile_secret_key_encrypted
					FROM realm_attack_protection
					WHERE realm_id > :lastRealmId
					  AND turnstile_secret_key_encrypted IS NOT NULL
					ORDER BY realm_id ASC
					LIMIT :batchSize
					""")
					.param("lastRealmId", lastRealmId)
					.param("batchSize", this.batchSize)
					.query((rs, rowNum) -> {
						UUID realmId = rs.getObject("realm_id", UUID.class);
						return new SingleColumnRow(realmId, realmId, rs.getString("turnstile_secret_key_encrypted"), null);
					})
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT realm_id, turnstile_secret_key_encrypted
				FROM realm_attack_protection
				WHERE turnstile_secret_key_encrypted IS NOT NULL
				ORDER BY realm_id ASC
				LIMIT :batchSize
				""")
				.param("batchSize", this.batchSize)
				.query((rs, rowNum) -> {
					UUID realmId = rs.getObject("realm_id", UUID.class);
					return new SingleColumnRow(realmId, realmId, rs.getString("turnstile_secret_key_encrypted"), null);
				})
				.list();
	}

	private BatchOutcome applyAttackProtectionUpdates(List<SingleColumnUpdate> updates) {
		long reencrypted = 0;
		long skippedConcurrent = 0;
		Set<UUID> affectedRealms = new LinkedHashSet<>();
		for (SingleColumnUpdate update : updates) {
			int rows = this.jdbcClient.sql("""
					UPDATE realm_attack_protection
					SET turnstile_secret_key_encrypted = :newValue
					WHERE realm_id IN (
						SELECT realm_id FROM realm_attack_protection
						WHERE realm_id = :realmId
						  AND turnstile_secret_key_encrypted = :oldValue
						FOR UPDATE SKIP LOCKED
					)
					AND realm_id = :realmId
					""")
					.param("newValue", update.newCiphertext())
					.param("realmId", update.realmId())
					.param("oldValue", update.oldCiphertext())
					.update();
			if (rows > 0) {
				reencrypted++;
				affectedRealms.add(update.realmId());
			}
			else {
				skippedConcurrent++;
			}
		}
		for (UUID realmId : affectedRealms) {
			this.cacheInvalidationService.publishAndInvalidateLocal(
					CacheInvalidationService.CACHE_ATTACK_PROTECTION_SETTINGS,
					realmId.toString()
			);
		}
		return new BatchOutcome(reencrypted, skippedConcurrent);
	}

	private static TransactionOperations createReadTx(@Nullable PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate template = new TransactionTemplate(transactionManager);
		template.setReadOnly(true);
		return template;
	}

	private static TransactionOperations createWriteTx(@Nullable PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		return new TransactionTemplate(transactionManager);
	}

	private record SingleColumnRow(UUID pk, UUID realmId, String ciphertext, @Nullable String cacheKey) {
	}

	private record SingleColumnUpdate(
			UUID pk,
			UUID realmId,
			String oldCiphertext,
			String newCiphertext,
			@Nullable String cacheKey
	) {
	}

	private record SmtpRow(UUID realmId, @Nullable String encryptedPassword, @Nullable String apiKeyEncrypted) {
	}

	private record SmtpUpdate(
			UUID realmId,
			@Nullable String oldPassword,
			@Nullable String newPassword,
			@Nullable String oldApiKey,
			@Nullable String newApiKey
	) {
	}

	private record BatchOutcome(long reencrypted, long skippedConcurrent) {
	}

}
