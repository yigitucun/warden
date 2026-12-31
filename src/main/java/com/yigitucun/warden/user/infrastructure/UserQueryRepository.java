package com.yigitucun.warden.user.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.user.domain.User;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserQueryRepository {

	private final JdbcClient jdbcClient;

	public UserQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<User> findByRealm(UUID realmId, String searchQuery, int limit, int offset) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, username, email, first_name, last_name,
					       enabled, email_verified, email_mfa_enabled, failed_login_attempts, locked_until,
					       last_failed_login_at,
					       public_metadata::text AS public_metadata,
					       private_metadata::text AS private_metadata,
					       scim_external_id,
					       created_at, updated_at
					FROM users
					WHERE realm_id = :realmId
					  AND (LOWER(username) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(email, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY created_at DESC, id DESC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, username, email, first_name, last_name,
				       enabled, email_verified, email_mfa_enabled, failed_login_attempts, locked_until,
				       last_failed_login_at,
				       public_metadata::text AS public_metadata,
				       private_metadata::text AS private_metadata,
				       scim_external_id,
				       created_at, updated_at
				FROM users
				WHERE realm_id = :realmId
				ORDER BY created_at DESC, id DESC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapRow)
				.list();
	}

	public long countByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM users
					WHERE realm_id = :realmId
					  AND (LOWER(username) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(email, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM users
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
	}

	public List<User> findByRealmIdAndIdIn(UUID realmId, Collection<UUID> userIds) {
		if (userIds == null || userIds.isEmpty()) {
			return List.of();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, username, email, first_name, last_name,
				       enabled, email_verified, email_mfa_enabled, failed_login_attempts, locked_until,
				       last_failed_login_at,
				       public_metadata::text AS public_metadata,
				       private_metadata::text AS private_metadata,
				       scim_external_id,
				       created_at, updated_at
				FROM users
				WHERE realm_id = :realmId AND id IN (:userIds)
				""")
				.param("realmId", realmId)
				.param("userIds", userIds)
				.query(this::mapRow)
				.list();
	}

	public List<User> findByRealmIdAndUsernamesOrEmails(
			UUID realmId,
			Collection<String> usernames,
			Collection<String> emails
	) {
		boolean hasUsernames = usernames != null && !usernames.isEmpty();
		boolean hasEmails = emails != null && !emails.isEmpty();
		if (!hasUsernames && !hasEmails) {
			return List.of();
		}
		if (hasUsernames && hasEmails) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, username, email, first_name, last_name,
					       enabled, email_verified, email_mfa_enabled, failed_login_attempts, locked_until,
					       last_failed_login_at,
					       public_metadata::text AS public_metadata,
					       private_metadata::text AS private_metadata,
					       scim_external_id,
					       created_at, updated_at
					FROM users
					WHERE realm_id = :realmId
					  AND (username IN (:usernames) OR email IN (:emails))
					""")
					.param("realmId", realmId)
					.param("usernames", usernames)
					.param("emails", emails)
					.query(this::mapRow)
					.list();
		}
		if (hasUsernames) {
			return this.jdbcClient.sql("""
					SELECT id, realm_id, username, email, first_name, last_name,
					       enabled, email_verified, email_mfa_enabled, failed_login_attempts, locked_until,
					       last_failed_login_at,
					       public_metadata::text AS public_metadata,
					       private_metadata::text AS private_metadata,
					       scim_external_id,
					       created_at, updated_at
					FROM users
					WHERE realm_id = :realmId
					  AND username IN (:usernames)
					""")
					.param("realmId", realmId)
					.param("usernames", usernames)
					.query(this::mapRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, username, email, first_name, last_name,
				       enabled, email_verified, email_mfa_enabled, failed_login_attempts, locked_until,
				       last_failed_login_at,
				       public_metadata::text AS public_metadata,
				       private_metadata::text AS private_metadata,
				       scim_external_id,
				       created_at, updated_at
				FROM users
				WHERE realm_id = :realmId
				  AND email IN (:emails)
				""")
				.param("realmId", realmId)
				.param("emails", emails)
				.query(this::mapRow)
				.list();
	}

	public Optional<User> recordFailedLogin(
			UUID realmId,
			UUID userId,
			int maxLoginFailures,
			Instant windowCutoff,
			Instant lockoutUntil,
			Instant now
	) {
		Timestamp nowTs = Timestamp.from(now);
		return this.jdbcClient.sql("""
				UPDATE users
				SET failed_login_attempts = CASE
				        WHEN (locked_until IS NOT NULL AND locked_until <= CAST(:now AS timestamptz))
				          OR (last_failed_login_at IS NOT NULL AND last_failed_login_at < CAST(:windowCutoff AS timestamptz))
				        THEN 1
				        ELSE failed_login_attempts + 1
				    END,
				    locked_until = CASE
				        WHEN (
				            CASE
				                WHEN (locked_until IS NOT NULL AND locked_until <= CAST(:now AS timestamptz))
				                  OR (last_failed_login_at IS NOT NULL AND last_failed_login_at < CAST(:windowCutoff AS timestamptz))
				                THEN 1
				                ELSE failed_login_attempts + 1
				            END
				        ) >= :maxLoginFailures
				        THEN CAST(:lockoutUntil AS timestamptz)
				        ELSE CAST(NULL AS timestamptz)
				    END,
				    last_failed_login_at = CAST(:now AS timestamptz),
				    updated_at = CAST(:now AS timestamptz)
				WHERE realm_id = :realmId
				  AND id = :userId
				RETURNING id, realm_id, username, email, first_name, last_name,
				          enabled, email_verified, email_mfa_enabled, failed_login_attempts, locked_until,
				          last_failed_login_at,
				          public_metadata::text AS public_metadata,
				          private_metadata::text AS private_metadata,
				          scim_external_id,
				          created_at, updated_at
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.param("maxLoginFailures", maxLoginFailures)
				.param("windowCutoff", Timestamp.from(windowCutoff))
				.param("lockoutUntil", Timestamp.from(lockoutUntil))
				.param("now", nowTs)
				.query(this::mapRow)
				.optional();
	}

	public int resetFailedLoginAttempts(UUID realmId, UUID userId, Instant now) {
		return this.jdbcClient.sql("""
				UPDATE users
				SET failed_login_attempts = 0,
				    locked_until = NULL,
				    last_failed_login_at = NULL,
				    updated_at = :now
				WHERE realm_id = :realmId
				  AND id = :userId
				  AND (failed_login_attempts > 0 OR locked_until IS NOT NULL OR last_failed_login_at IS NOT NULL)
				""")
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
	}

	public List<String> findExistingUsernames(UUID realmId, Collection<String> candidates) {
		if (candidates == null || candidates.isEmpty()) {
			return List.of();
		}
		return this.jdbcClient.sql("""
				SELECT username
				FROM users
				WHERE realm_id = :realmId
				  AND username IN (:candidates)
				""")
				.param("realmId", realmId)
				.param("candidates", candidates)
				.query(String.class)
				.list();
	}

	public List<String> findUsernamesByBaseOrDashPrefix(UUID realmId, String baseUsername) {
		List<String> candidates = new ArrayList<>(26);
		candidates.add(baseUsername);
		for (int suffix = 1; suffix <= 25; suffix++) {
			candidates.add(baseUsername + "-" + suffix);
		}
		return findExistingUsernames(realmId, candidates);
	}

	private static String toLikePattern(String searchQuery) {
		if (searchQuery == null || searchQuery.isBlank()) {
			return null;
		}
		String escaped = searchQuery.trim().toLowerCase(Locale.ROOT)
				.replace("\\", "\\\\")
				.replace("%", "\\%")
				.replace("_", "\\_");
		return "%" + escaped + "%";
	}

	public int updateMetadata(
			UUID realmId,
			UUID userId,
			String publicMetadataJson,
			String privateMetadataJson,
			Instant now
	) {
		return this.jdbcClient.sql("""
				UPDATE users
				SET public_metadata = CAST(:publicMetadata AS jsonb),
				    private_metadata = CAST(:privateMetadata AS jsonb),
				    updated_at = :now
				WHERE realm_id = :realmId
				  AND id = :userId
				""")
				.param("publicMetadata", publicMetadataJson)
				.param("privateMetadata", privateMetadataJson)
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("userId", userId)
				.update();
	}

	public boolean existsByRealmIdAndUsernameIgnoreCase(UUID realmId, String username, UUID excludeUserId) {
		if (excludeUserId != null) {
			return this.jdbcClient.sql("""
					SELECT 1
					FROM users
					WHERE realm_id = :realmId
					  AND LOWER(username) = LOWER(:username)
					  AND id <> :excludeUserId
					LIMIT 1
					""")
					.param("realmId", realmId)
					.param("username", username)
					.param("excludeUserId", excludeUserId)
					.query(Integer.class)
					.optional()
					.isPresent();
		}
		return this.jdbcClient.sql("""
				SELECT 1
				FROM users
				WHERE realm_id = :realmId
				  AND LOWER(username) = LOWER(:username)
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("username", username)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public boolean existsByRealmIdAndScimExternalId(UUID realmId, String scimExternalId, UUID excludeUserId) {
		if (excludeUserId != null) {
			return this.jdbcClient.sql("""
					SELECT 1
					FROM users
					WHERE realm_id = :realmId
					  AND scim_external_id = :scimExternalId
					  AND id <> :excludeUserId
					LIMIT 1
					""")
					.param("realmId", realmId)
					.param("scimExternalId", scimExternalId)
					.param("excludeUserId", excludeUserId)
					.query(Integer.class)
					.optional()
					.isPresent();
		}
		return this.jdbcClient.sql("""
				SELECT 1
				FROM users
				WHERE realm_id = :realmId
				  AND scim_external_id = :scimExternalId
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("scimExternalId", scimExternalId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	private User mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp lockedUntil = rs.getTimestamp("locked_until");
		Timestamp lastFailedLoginAt = rs.getTimestamp("last_failed_login_at");
		return new User(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("username"),
				rs.getString("email"),
				rs.getString("first_name"),
				rs.getString("last_name"),
				rs.getBoolean("enabled"),
				rs.getBoolean("email_verified"),
				rs.getBoolean("email_mfa_enabled"),
				rs.getInt("failed_login_attempts"),
				lockedUntil != null ? lockedUntil.toInstant() : null,
				lastFailedLoginAt != null ? lastFailedLoginAt.toInstant() : null,
				rs.getString("public_metadata"),
				rs.getString("private_metadata"),
				rs.getString("scim_external_id"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

}
