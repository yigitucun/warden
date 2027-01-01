package com.yigitucun.warden.realm.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.realm.domain.RealmSearchSummary;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RealmQueryRepository {

	private final JdbcClient jdbcClient;

	public RealmQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<RealmSearchSummary> search(String searchQuery, int limit) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT id, name, display_name, enabled
					FROM realms
					WHERE LOWER(name) LIKE :pattern ESCAPE '\\'
					   OR LOWER(COALESCE(display_name, '')) LIKE :pattern ESCAPE '\\'
					ORDER BY name ASC, id ASC
					LIMIT :limit
					""")
					.param("pattern", pattern)
					.param("limit", limit)
					.query(this::mapSummaryRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT id, name, display_name, enabled
				FROM realms
				ORDER BY name ASC, id ASC
				LIMIT :limit
				""")
				.param("limit", limit)
				.query(this::mapSummaryRow)
				.list();
	}

	private RealmSearchSummary mapSummaryRow(ResultSet rs, int rowNum) throws SQLException {
		return new RealmSearchSummary(
				rs.getObject("id", UUID.class),
				rs.getString("name"),
				rs.getString("display_name"),
				rs.getBoolean("enabled")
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
