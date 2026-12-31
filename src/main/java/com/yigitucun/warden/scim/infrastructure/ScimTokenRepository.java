package com.yigitucun.warden.scim.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.scim.domain.ScimToken;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class ScimTokenRepository {

	private final JdbcClient jdbcClient;

	public ScimTokenRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public ScimToken insert(ScimToken token) {
		this.jdbcClient.sql("""
				INSERT INTO scim_tokens (
				    id, realm_id, organization_id, name, token_prefix, token_hash,
				    enabled, expires_at, last_used_at, created_by, created_at, revoked_at
				)
				VALUES (
				    :id, :realmId, :organizationId, :name, :tokenPrefix, :tokenHash,
				    :enabled, :expiresAt, :lastUsedAt, :createdBy, :createdAt, :revokedAt
				)
				""")
				.param("id", token.id())
				.param("realmId", token.realmId())
				.param("organizationId", token.organizationId())
				.param("name", token.name())
				.param("tokenPrefix", token.tokenPrefix())
				.param("tokenHash", token.tokenHash())
				.param("enabled", token.enabled())
				.param("expiresAt", toTimestamp(token.expiresAt()))
				.param("lastUsedAt", toTimestamp(token.lastUsedAt()))
				.param("createdBy", token.createdBy())
				.param("createdAt", Timestamp.from(token.createdAt()))
				.param("revokedAt", toTimestamp(token.revokedAt()))
				.update();
		return token;
	}

	public Optional<ScimToken> findByRealmIdAndTokenHash(UUID realmId, String tokenHash) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, name, token_prefix, token_hash,
				       enabled, expires_at, last_used_at, created_by, created_at, revoked_at
				FROM scim_tokens
				WHERE realm_id = :realmId
				  AND token_hash = :tokenHash
				""")
				.param("realmId", realmId)
				.param("tokenHash", tokenHash)
				.query(this::mapRow)
				.optional();
	}

	public Optional<ScimToken> findByRealmIdAndId(UUID realmId, UUID tokenId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, name, token_prefix, token_hash,
				       enabled, expires_at, last_used_at, created_by, created_at, revoked_at
				FROM scim_tokens
				WHERE realm_id = :realmId
				  AND id = :tokenId
				""")
				.param("realmId", realmId)
				.param("tokenId", tokenId)
				.query(this::mapRow)
				.optional();
	}

	public List<ScimToken> findAllByRealmId(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, name, token_prefix, token_hash,
				       enabled, expires_at, last_used_at, created_by, created_at, revoked_at
				FROM scim_tokens
				WHERE realm_id = :realmId
				ORDER BY created_at DESC, id DESC
				""")
				.param("realmId", realmId)
				.query(this::mapRow)
				.list();
	}

	public List<ScimToken> findAllByRealmIdAndOrganizationId(UUID realmId, @Nullable UUID organizationId) {
		if (organizationId == null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, organization_id, name, token_prefix, token_hash,
					       enabled, expires_at, last_used_at, created_by, created_at, revoked_at
					FROM scim_tokens
					WHERE realm_id = :realmId
					  AND organization_id IS NULL
					ORDER BY created_at DESC, id DESC
					""")
					.param("realmId", realmId)
					.query(this::mapRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, name, token_prefix, token_hash,
				       enabled, expires_at, last_used_at, created_by, created_at, revoked_at
				FROM scim_tokens
				WHERE realm_id = :realmId
				  AND organization_id = :organizationId
				ORDER BY created_at DESC, id DESC
				""")
				.param("realmId", realmId)
				.param("organizationId", organizationId)
				.query(this::mapRow)
				.list();
	}

	public int touchLastUsedIfStale(UUID realmId, UUID tokenId, Instant now, Instant staleCutoff) {
		return this.jdbcClient.sql("""
				UPDATE scim_tokens
				SET last_used_at = :now
				WHERE realm_id = :realmId
				  AND id = :tokenId
				  AND (last_used_at IS NULL OR last_used_at <= :staleCutoff)
				""")
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("tokenId", tokenId)
				.param("staleCutoff", Timestamp.from(staleCutoff))
				.update();
	}

	public boolean revoke(UUID realmId, UUID tokenId, Instant revokedAt) {
		return this.jdbcClient.sql("""
				UPDATE scim_tokens
				SET enabled = FALSE,
				    revoked_at = COALESCE(revoked_at, :revokedAt)
				WHERE realm_id = :realmId
				  AND id = :tokenId
				  AND (enabled = TRUE OR revoked_at IS NULL)
				""")
				.param("revokedAt", Timestamp.from(revokedAt))
				.param("realmId", realmId)
				.param("tokenId", tokenId)
				.update() > 0;
	}

	public boolean deleteByRealmIdAndId(UUID realmId, UUID tokenId) {
		return this.jdbcClient.sql("""
				DELETE FROM scim_tokens
				WHERE realm_id = :realmId
				  AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", tokenId)
				.update() > 0;
	}

	private ScimToken mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp expiresAt = rs.getTimestamp("expires_at");
		Timestamp lastUsedAt = rs.getTimestamp("last_used_at");
		Timestamp revokedAt = rs.getTimestamp("revoked_at");
		return new ScimToken(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("organization_id", UUID.class),
				rs.getString("name"),
				rs.getString("token_prefix"),
				rs.getString("token_hash"),
				rs.getBoolean("enabled"),
				expiresAt != null ? expiresAt.toInstant() : null,
				lastUsedAt != null ? lastUsedAt.toInstant() : null,
				rs.getString("created_by"),
				rs.getTimestamp("created_at").toInstant(),
				revokedAt != null ? revokedAt.toInstant() : null
		);
	}

	private static @Nullable Timestamp toTimestamp(@Nullable Instant instant) {
		return instant != null ? Timestamp.from(instant) : null;
	}

}
