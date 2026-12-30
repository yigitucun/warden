package com.yigitucun.warden.idp.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.idp.domain.FederatedIdentity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class FederatedIdentityRepository {

	private static final String SELECT_COLUMNS = """
			SELECT id, realm_id, user_id, provider_id, external_user_id, external_email,
			       external_username, created_at, last_used_at
			FROM user_federated_identities
			""";

	private final JdbcClient jdbcClient;

	public FederatedIdentityRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<FederatedIdentity> findByRealmIdAndId(UUID realmId, UUID id) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.query(FederatedIdentityRepository::mapRow)
				.optional();
	}

	public Optional<FederatedIdentity> findByRealmIdAndUserIdAndId(UUID realmId, UUID userId, UUID id) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId AND user_id = :userId AND id = :id
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("id", id)
				.query(FederatedIdentityRepository::mapRow)
				.optional();
	}

	public Optional<FederatedIdentity> findByRealmIdAndUserIdAndProviderId(
			UUID realmId,
			UUID userId,
			UUID providerId
	) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId
				  AND user_id = :userId
				  AND provider_id = :providerId
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("providerId", providerId)
				.query(FederatedIdentityRepository::mapRow)
				.optional();
	}

	public Optional<FederatedIdentity> findByRealmIdAndProviderIdAndExternalUserId(
			UUID realmId,
			UUID providerId,
			String externalUserId
	) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId
				  AND provider_id = :providerId
				  AND external_user_id = :externalUserId
				""")
				.param("realmId", realmId)
				.param("providerId", providerId)
				.param("externalUserId", externalUserId)
				.query(FederatedIdentityRepository::mapRow)
				.optional();
	}

	public List<FederatedIdentity> findAllByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId AND user_id = :userId
				ORDER BY created_at ASC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(FederatedIdentityRepository::mapRow)
				.list();
	}

	public int countOtherEnabledByRealmIdAndUserId(UUID realmId, UUID userId, UUID excludeIdentityId) {
		Integer count = this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM user_federated_identities ufi
				JOIN realm_identity_providers rip
				  ON rip.realm_id = ufi.realm_id AND rip.id = ufi.provider_id
				WHERE ufi.realm_id = :realmId
				  AND ufi.user_id = :userId
				  AND ufi.id <> :excludeIdentityId
				  AND rip.enabled = TRUE
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("excludeIdentityId", excludeIdentityId)
				.query(Integer.class)
				.single();
		return count != null ? count : 0;
	}

	public void lockUserForUpdate(UUID realmId, UUID userId) {
		this.jdbcClient.sql("""
				SELECT id
				FROM users
				WHERE realm_id = :realmId AND id = :userId
				FOR UPDATE
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(UUID.class)
				.optional();
	}

	public FederatedIdentity insert(FederatedIdentity link) {
		Timestamp lastUsed = link.lastUsedAt() != null ? Timestamp.from(link.lastUsedAt()) : null;
		this.jdbcClient.sql("""
				INSERT INTO user_federated_identities (
				    id, realm_id, user_id, provider_id, external_user_id, external_email,
				    external_username, created_at, last_used_at
				)
				VALUES (
				    :id, :realmId, :userId, :providerId, :externalUserId, :externalEmail,
				    :externalUsername, :createdAt, :lastUsedAt
				)
				""")
				.param("id", link.id())
				.param("realmId", link.realmId())
				.param("userId", link.userId())
				.param("providerId", link.providerId())
				.param("externalUserId", link.externalUserId())
				.param("externalEmail", link.externalEmail())
				.param("externalUsername", link.externalUsername())
				.param("createdAt", Timestamp.from(link.createdAt()))
				.param("lastUsedAt", lastUsed)
				.update();
		return link;
	}

	public void updateUsageMetadata(
			UUID realmId,
			UUID id,
			String externalEmail,
			String externalUsername,
			Instant lastUsedAt
	) {
		this.jdbcClient.sql("""
				UPDATE user_federated_identities
				SET external_email = COALESCE(:externalEmail, external_email),
				    external_username = COALESCE(:externalUsername, external_username),
				    last_used_at = :lastUsedAt
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.param("externalEmail", externalEmail)
				.param("externalUsername", externalUsername)
				.param("lastUsedAt", Timestamp.from(lastUsedAt))
				.update();
	}

	public boolean deleteByRealmIdAndId(UUID realmId, UUID id) {
		int deleted = this.jdbcClient.sql("""
				DELETE FROM user_federated_identities
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.update();
		return deleted == 1;
	}

	public boolean deleteByRealmIdAndUserIdAndId(UUID realmId, UUID userId, UUID id) {
		int deleted = this.jdbcClient.sql("""
				DELETE FROM user_federated_identities
				WHERE realm_id = :realmId AND user_id = :userId AND id = :id
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("id", id)
				.update();
		return deleted == 1;
	}

	private static FederatedIdentity mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp lastUsedTs = rs.getTimestamp("last_used_at");
		return new FederatedIdentity(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("user_id", UUID.class),
				rs.getObject("provider_id", UUID.class),
				rs.getString("external_user_id"),
				rs.getString("external_email"),
				rs.getString("external_username"),
				rs.getTimestamp("created_at").toInstant(),
				lastUsedTs != null ? lastUsedTs.toInstant() : null
		);
	}

}
