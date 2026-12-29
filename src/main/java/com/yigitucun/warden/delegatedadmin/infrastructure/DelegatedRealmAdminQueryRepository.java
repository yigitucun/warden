package com.yigitucun.warden.delegatedadmin.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminView;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class DelegatedRealmAdminQueryRepository {

	private final JdbcClient jdbcClient;

	public DelegatedRealmAdminQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public boolean hasAnyNonMasterGrant(UUID userId) {
		Integer found = this.jdbcClient.sql("""
				SELECT 1
				FROM delegated_realm_admins d
				INNER JOIN realms r ON r.id = d.target_realm_id
				INNER JOIN users u ON u.id = d.user_id
				INNER JOIN realms ur ON ur.id = u.realm_id
				WHERE d.user_id = :userId
				  AND ur.name = :masterName
				  AND r.name <> :masterName
				LIMIT 1
				""")
				.param("userId", userId)
				.param("masterName", Realm.MASTER_NAME)
				.query(Integer.class)
				.optional()
				.orElse(null);
		return found != null;
	}

	public Optional<DelegatedAdminAccessLevel> findAccessLevelByUserIdAndRealmSlug(UUID userId, String targetRealmSlug) {
		return this.jdbcClient.sql("""
				SELECT d.access_level
				FROM delegated_realm_admins d
				INNER JOIN realms r ON r.id = d.target_realm_id
				INNER JOIN users u ON u.id = d.user_id
				INNER JOIN realms ur ON ur.id = u.realm_id
				WHERE d.user_id = :userId
				  AND ur.name = :masterName
				  AND r.name = :targetRealmSlug
				  AND r.name <> :masterName
				LIMIT 1
				""")
				.param("userId", userId)
				.param("masterName", Realm.MASTER_NAME)
				.param("targetRealmSlug", targetRealmSlug)
				.query(String.class)
				.optional()
				.map(DelegatedAdminAccessLevel::parse);
	}

	public List<UUID> findAssignedRealmIds(UUID userId, String searchQuery, int limit) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT r.id
					FROM delegated_realm_admins d
					INNER JOIN realms r ON r.id = d.target_realm_id
					INNER JOIN users u ON u.id = d.user_id
					INNER JOIN realms ur ON ur.id = u.realm_id
					WHERE d.user_id = :userId
					  AND ur.name = :masterName
					  AND r.name <> :masterName
					  AND (LOWER(r.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(r.display_name, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY r.name ASC, r.id ASC
					LIMIT :limit
					""")
					.param("userId", userId)
					.param("masterName", Realm.MASTER_NAME)
					.param("pattern", pattern)
					.param("limit", limit)
					.query(UUID.class)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT r.id
				FROM delegated_realm_admins d
				INNER JOIN realms r ON r.id = d.target_realm_id
				INNER JOIN users u ON u.id = d.user_id
				INNER JOIN realms ur ON ur.id = u.realm_id
				WHERE d.user_id = :userId
				  AND ur.name = :masterName
				  AND r.name <> :masterName
				ORDER BY r.name ASC, r.id ASC
				LIMIT :limit
				""")
				.param("userId", userId)
				.param("masterName", Realm.MASTER_NAME)
				.param("limit", limit)
				.query(UUID.class)
				.list();
	}

	public List<UUID> findAllAssignedRealmIds(UUID userId) {
		return this.jdbcClient.sql("""
				SELECT r.id
				FROM delegated_realm_admins d
				INNER JOIN realms r ON r.id = d.target_realm_id
				INNER JOIN users u ON u.id = d.user_id
				INNER JOIN realms ur ON ur.id = u.realm_id
				WHERE d.user_id = :userId
				  AND ur.name = :masterName
				  AND r.name <> :masterName
				ORDER BY r.name ASC, r.id ASC
				""")
				.param("userId", userId)
				.param("masterName", Realm.MASTER_NAME)
				.query(UUID.class)
				.list();
	}

	public List<DelegatedRealmAdminView> findViewsByTargetRealmId(UUID targetRealmId) {
		return this.jdbcClient.sql("""
				SELECT d.id,
				       d.user_id,
				       u.username,
				       u.email,
				       u.first_name,
				       u.last_name,
				       u.enabled AS user_enabled,
				       d.target_realm_id,
				       r.name AS target_realm_slug,
				       d.access_level,
				       d.granted_by_user_id,
				       gu.username AS granted_by_username,
				       d.created_at,
				       d.updated_at
				FROM delegated_realm_admins d
				INNER JOIN users u ON u.id = d.user_id
				INNER JOIN realms r ON r.id = d.target_realm_id
				LEFT JOIN users gu ON gu.id = d.granted_by_user_id
				WHERE d.target_realm_id = :targetRealmId
				ORDER BY u.username ASC, d.id ASC
				""")
				.param("targetRealmId", targetRealmId)
				.query(this::mapViewRow)
				.list();
	}

	public Optional<DelegatedRealmAdminView> findViewByTargetRealmIdAndUserId(UUID targetRealmId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT d.id,
				       d.user_id,
				       u.username,
				       u.email,
				       u.first_name,
				       u.last_name,
				       u.enabled AS user_enabled,
				       d.target_realm_id,
				       r.name AS target_realm_slug,
				       d.access_level,
				       d.granted_by_user_id,
				       gu.username AS granted_by_username,
				       d.created_at,
				       d.updated_at
				FROM delegated_realm_admins d
				INNER JOIN users u ON u.id = d.user_id
				INNER JOIN realms r ON r.id = d.target_realm_id
				LEFT JOIN users gu ON gu.id = d.granted_by_user_id
				WHERE d.target_realm_id = :targetRealmId
				  AND d.user_id = :userId
				LIMIT 1
				""")
				.param("targetRealmId", targetRealmId)
				.param("userId", userId)
				.query(this::mapViewRow)
				.optional();
	}

	public List<UUID> findCandidateMasterUserIds(UUID masterRealmId, UUID targetRealmId, String searchQuery, int limit) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT u.id
					FROM users u
					WHERE u.realm_id = :masterRealmId
					  AND NOT EXISTS (
					      SELECT 1 FROM delegated_realm_admins d
					      WHERE d.target_realm_id = :targetRealmId
					        AND d.user_id = u.id
					  )
					  AND (LOWER(u.username) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.email, '')) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.first_name, '')) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.last_name, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY u.username ASC, u.id ASC
					LIMIT :limit
					""")
					.param("masterRealmId", masterRealmId)
					.param("targetRealmId", targetRealmId)
					.param("pattern", pattern)
					.param("limit", limit)
					.query(UUID.class)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT u.id
				FROM users u
				WHERE u.realm_id = :masterRealmId
				  AND NOT EXISTS (
				      SELECT 1 FROM delegated_realm_admins d
				      WHERE d.target_realm_id = :targetRealmId
				        AND d.user_id = u.id
				  )
				ORDER BY u.username ASC, u.id ASC
				LIMIT :limit
				""")
				.param("masterRealmId", masterRealmId)
				.param("targetRealmId", targetRealmId)
				.param("limit", limit)
				.query(UUID.class)
				.list();
	}

	private DelegatedRealmAdminView mapViewRow(ResultSet rs, int rowNum) throws SQLException {
		return new DelegatedRealmAdminView(
				rs.getObject("id", UUID.class),
				rs.getObject("user_id", UUID.class),
				rs.getString("username"),
				rs.getString("email"),
				rs.getString("first_name"),
				rs.getString("last_name"),
				rs.getBoolean("user_enabled"),
				rs.getObject("target_realm_id", UUID.class),
				rs.getString("target_realm_slug"),
				DelegatedAdminAccessLevel.parse(rs.getString("access_level")),
				rs.getObject("granted_by_user_id", UUID.class),
				rs.getString("granted_by_username"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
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

}
