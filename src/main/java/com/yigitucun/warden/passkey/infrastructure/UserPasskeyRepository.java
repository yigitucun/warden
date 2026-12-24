package com.yigitucun.warden.passkey.infrastructure;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.passkey.domain.UserPasskey;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserPasskeyRepository {

	private final JdbcClient jdbcClient;

	public UserPasskeyRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	/**
	 * Lists a user's passkeys for display or exclude/allow descriptor construction, intentionally
	 * omitting the {@code public_key_cose} BLOB column.
	 */
	public List<UserPasskey> findAllByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, credential_id, sign_count,
				       aaguid, transports, backup_eligible, backup_state, uv_initialized,
				       label, created_at, last_used_at
				FROM user_passkeys
				WHERE realm_id = :realmId AND user_id = :userId
				ORDER BY created_at DESC, id DESC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(UserPasskeyRepository::mapSummaryRow)
				.list();
	}

	public Optional<UserPasskey> findByRealmIdAndId(UUID realmId, UUID id) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, credential_id, public_key_cose, sign_count,
				       aaguid, transports, backup_eligible, backup_state, uv_initialized,
				       label, created_at, last_used_at
				FROM user_passkeys
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.query(UserPasskeyRepository::mapFullRow)
				.optional();
	}

	public Optional<UserPasskey> findByRealmIdAndCredentialId(UUID realmId, byte[] credentialId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, user_id, credential_id, public_key_cose, sign_count,
				       aaguid, transports, backup_eligible, backup_state, uv_initialized,
				       label, created_at, last_used_at
				FROM user_passkeys
				WHERE realm_id = :realmId AND credential_id = :credentialId
				""")
				.param("realmId", realmId)
				.param("credentialId", credentialId)
				.query(UserPasskeyRepository::mapFullRow)
				.optional();
	}

	public long countByRealmIdAndUserId(UUID realmId, UUID userId) {
		Long count = this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM user_passkeys
				WHERE realm_id = :realmId AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(Long.class)
				.single();
		return count != null ? count : 0L;
	}

	public UserPasskey insert(UserPasskey passkey) {
		byte[] publicKeyCose = passkey.publicKeyCose();
		if (publicKeyCose == null || publicKeyCose.length == 0) {
			throw new IllegalArgumentException("publicKeyCose must not be empty");
		}
		UUID id = passkey.id() != null ? passkey.id() : UUID.randomUUID();
		String[] transportsArray = passkey.transports().toArray(String[]::new);
		return this.jdbcClient.sql("""
				INSERT INTO user_passkeys (
				    id, realm_id, user_id, credential_id, public_key_cose, sign_count,
				    aaguid, transports, backup_eligible, backup_state, uv_initialized,
				    label, created_at, last_used_at
				)
				VALUES (
				    :id, :realmId, :userId, :credentialId, :publicKeyCose, :signCount,
				    :aaguid, :transports, :backupEligible, :backupState, :uvInitialized,
				    :label, :createdAt, :lastUsedAt
				)
				RETURNING id, realm_id, user_id, credential_id, public_key_cose, sign_count,
				          aaguid, transports, backup_eligible, backup_state, uv_initialized,
				          label, created_at, last_used_at
				""")
				.param("id", id)
				.param("realmId", passkey.realmId())
				.param("userId", passkey.userId())
				.param("credentialId", passkey.credentialId())
				.param("publicKeyCose", publicKeyCose)
				.param("signCount", passkey.signCount())
				.param("aaguid", passkey.aaguid())
				.param("transports", transportsArray)
				.param("backupEligible", passkey.backupEligible())
				.param("backupState", passkey.backupState())
				.param("uvInitialized", passkey.uvInitialized())
				.param("label", passkey.label())
				.param("createdAt", Timestamp.from(passkey.createdAt()))
				.param("lastUsedAt", passkey.lastUsedAt() != null ? Timestamp.from(passkey.lastUsedAt()) : null)
				.query(UserPasskeyRepository::mapFullRow)
				.single();
	}

	/**
	 * Atomically updates sign_count, backup_state, uv_initialized, and last_used_at.
	 * Allows 0 -> 0 for synced passkeys; otherwise requires strictly increasing sign_count
	 * and matches previousSignCount to prevent concurrent replay races.
	 */
	public boolean updateUsageAtomically(
			UUID realmId,
			UUID passkeyId,
			long previousSignCount,
			long newSignCount,
			boolean backupState,
			boolean uvInitialized,
			Instant lastUsedAt
	) {
		int updated = this.jdbcClient.sql("""
				UPDATE user_passkeys
				SET sign_count = :newSignCount,
				    backup_state = :backupState,
				    uv_initialized = :uvInitialized,
				    last_used_at = :lastUsedAt
				WHERE realm_id = :realmId
				  AND id = :id
				  AND sign_count = :previousSignCount
				  AND (
				      (:previousSignCount = 0 AND :newSignCount = 0)
				      OR :newSignCount > :previousSignCount
				  )
				""")
				.param("newSignCount", newSignCount)
				.param("backupState", backupState)
				.param("uvInitialized", uvInitialized)
				.param("lastUsedAt", Timestamp.from(lastUsedAt))
				.param("realmId", realmId)
				.param("id", passkeyId)
				.param("previousSignCount", previousSignCount)
				.update();
		return updated == 1;
	}

	public boolean deleteByRealmIdAndIdAndUserId(UUID realmId, UUID id, UUID userId) {
		int deleted = this.jdbcClient.sql("""
				DELETE FROM user_passkeys
				WHERE realm_id = :realmId AND id = :id AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("id", id)
				.param("userId", userId)
				.update();
		return deleted == 1;
	}

	public Optional<UserPasskey> updateLabelReturning(UUID realmId, UUID id, UUID userId, String label) {
		return this.jdbcClient.sql("""
				UPDATE user_passkeys
				SET label = :label
				WHERE realm_id = :realmId AND id = :id AND user_id = :userId
				RETURNING id, realm_id, user_id, credential_id, sign_count,
				          aaguid, transports, backup_eligible, backup_state, uv_initialized,
				          label, created_at, last_used_at
				""")
				.param("label", label)
				.param("realmId", realmId)
				.param("id", id)
				.param("userId", userId)
				.query(UserPasskeyRepository::mapSummaryRow)
				.optional();
	}

	public boolean updateLabel(UUID realmId, UUID id, UUID userId, String label) {
		return updateLabelReturning(realmId, id, userId, label).isPresent();
	}

	private static UserPasskey mapFullRow(ResultSet rs, int rowNum) throws SQLException {
		return mapRow(rs, rs.getBytes("public_key_cose"));
	}

	private static UserPasskey mapSummaryRow(ResultSet rs, int rowNum) throws SQLException {
		return mapRow(rs, null);
	}

	private static UserPasskey mapRow(ResultSet rs, byte[] publicKeyCose) throws SQLException {
		Array transportsArray = rs.getArray("transports");
		List<String> transports = List.of();
		if (transportsArray != null) {
			Object raw = transportsArray.getArray();
			if (raw instanceof String[] arr) {
				transports = Arrays.asList(arr);
			}
		}
		Timestamp lastUsedAt = rs.getTimestamp("last_used_at");
		return new UserPasskey(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("user_id", UUID.class),
				rs.getBytes("credential_id"),
				publicKeyCose,
				rs.getLong("sign_count"),
				rs.getObject("aaguid", UUID.class),
				transports,
				rs.getBoolean("backup_eligible"),
				rs.getBoolean("backup_state"),
				rs.getBoolean("uv_initialized"),
				rs.getString("label"),
				rs.getTimestamp("created_at").toInstant(),
				lastUsedAt != null ? lastUsedAt.toInstant() : null
		);
	}

}
