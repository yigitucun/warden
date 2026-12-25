package com.yigitucun.warden.resourceserver.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.resourceserver.application.ResourceServerSummary;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class ResourceServerQueryRepository {

	private final JdbcClient jdbcClient;

	public ResourceServerQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<ResourceServerSummary> findPageByRealm(UUID realmId, String searchQuery, int limit, int offset) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT rs.id, rs.realm_id, rs.identifier, rs.name, rs.description,
					       rs.access_token_ttl_seconds, rs.enabled, rs.created_at, rs.updated_at,
					       COUNT(s.id) AS scope_count
					FROM oauth2_resource_servers rs
					LEFT JOIN oauth2_resource_server_scopes s
					       ON s.realm_id = rs.realm_id AND s.resource_server_id = rs.id
					WHERE rs.realm_id = :realmId
					  AND (LOWER(rs.identifier) LIKE :pattern ESCAPE '\\'
					       OR LOWER(rs.name) LIKE :pattern ESCAPE '\\')
					GROUP BY rs.id
					ORDER BY rs.name ASC, rs.id ASC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapSummaryRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT rs.id, rs.realm_id, rs.identifier, rs.name, rs.description,
				       rs.access_token_ttl_seconds, rs.enabled, rs.created_at, rs.updated_at,
				       COUNT(s.id) AS scope_count
				FROM oauth2_resource_servers rs
				LEFT JOIN oauth2_resource_server_scopes s
				       ON s.realm_id = rs.realm_id AND s.resource_server_id = rs.id
				WHERE rs.realm_id = :realmId
				GROUP BY rs.id
				ORDER BY rs.name ASC, rs.id ASC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapSummaryRow)
				.list();
	}

	public long countByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM oauth2_resource_servers rs
					WHERE rs.realm_id = :realmId
					  AND (LOWER(rs.identifier) LIKE :pattern ESCAPE '\\'
					       OR LOWER(rs.name) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM oauth2_resource_servers rs
				WHERE rs.realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
	}

	public int pruneScopeFromClientAccess(UUID realmId, UUID resourceServerId, String scopeName, Instant updatedAt) {
		return this.jdbcClient.sql("""
				UPDATE oauth2_client_api_access
				SET allowed_scopes = array_remove(allowed_scopes, :scopeName),
				    updated_at = :updatedAt
				WHERE realm_id = :realmId
				  AND resource_server_id = :resourceServerId
				  AND :scopeName = ANY(allowed_scopes)
				""")
				.param("realmId", realmId)
				.param("resourceServerId", resourceServerId)
				.param("scopeName", scopeName)
				.param("updatedAt", Timestamp.from(updatedAt))
				.update();
	}

	private ResourceServerSummary mapSummaryRow(ResultSet rs, int rowNum) throws SQLException {
		Integer ttl = rs.getObject("access_token_ttl_seconds", Integer.class);
		ResourceServer server = new ResourceServer(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("identifier"),
				rs.getString("name"),
				rs.getString("description"),
				ttl,
				rs.getBoolean("enabled"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
		long scopeCount = rs.getLong("scope_count");
		return new ResourceServerSummary(server, scopeCount);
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
