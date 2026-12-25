package com.yigitucun.warden.attackprotection.infrastructure;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.SecurityTimeRange;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class SecurityCenterQueryRepository {

	private final JdbcClient jdbcClient;

	public SecurityCenterQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<AggregatedBucketRow> findAggregatedBuckets(
			UUID realmId,
			SecurityTimeRange range,
			Instant startInclusive,
			Instant endExclusive,
			List<String> clientKeys,
			List<String> connectionKeys
	) {
		String bucketExpr = switch (range) {
			case LAST_24H -> "bucket_hour";
			case LAST_7D -> "(date_trunc('day', bucket_hour AT TIME ZONE 'UTC') "
					+ "+ ((EXTRACT(HOUR FROM bucket_hour AT TIME ZONE 'UTC')::int / 6) * INTERVAL '6 hours')) AT TIME ZONE 'UTC'";
			case LAST_30D, LAST_90D -> "date_trunc('day', bucket_hour AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'";
		};

		StringBuilder sql = new StringBuilder("""
				SELECT %s AS bucket_start,
				       event_type,
				       COALESCE(SUM(event_count), 0) AS total_count
				FROM security_metric_buckets
				WHERE realm_id = :realmId
				  AND bucket_hour >= :startInclusive
				  AND bucket_hour < :endExclusive
				""".formatted(bucketExpr));

		appendKeyFilters(sql, clientKeys, connectionKeys);
		sql.append(" GROUP BY 1, event_type ORDER BY 1 ASC");

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId)
				.param("startInclusive", Timestamp.from(startInclusive))
				.param("endExclusive", Timestamp.from(endExclusive));
		spec = bindKeyFilters(spec, clientKeys, connectionKeys);

		return spec.query((rs, rowNum) -> new AggregatedBucketRow(
				rs.getTimestamp("bucket_start").toInstant(),
				SecurityEventType.valueOf(rs.getString("event_type")),
				rs.getLong("total_count")
		)).list();
	}

	public List<TopKeyRow> findTopApplications(
			UUID realmId,
			Instant startInclusive,
			Instant endExclusive,
			List<String> clientKeys,
			List<String> connectionKeys,
			int limit
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT client_key AS item_key,
				       COALESCE(SUM(event_count), 0) AS total_count
				FROM security_metric_buckets
				WHERE realm_id = :realmId
				  AND bucket_hour >= :startInclusive
				  AND bucket_hour < :endExclusive
				  AND client_key <> ''
				""");
		appendKeyFilters(sql, clientKeys, connectionKeys);
		sql.append("""
				 GROUP BY client_key
				 ORDER BY total_count DESC, client_key ASC
				 LIMIT :limit
				""");

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId)
				.param("startInclusive", Timestamp.from(startInclusive))
				.param("endExclusive", Timestamp.from(endExclusive))
				.param("limit", Math.max(1, limit));
		spec = bindKeyFilters(spec, clientKeys, connectionKeys);

		return spec.query((rs, rowNum) -> new TopKeyRow(
				rs.getString("item_key"),
				rs.getLong("total_count")
		)).list();
	}

	public List<TopKeyRow> findTopConnections(
			UUID realmId,
			Instant startInclusive,
			Instant endExclusive,
			List<String> clientKeys,
			List<String> connectionKeys,
			int limit
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT connection_key AS item_key,
				       COALESCE(SUM(event_count), 0) AS total_count
				FROM security_metric_buckets
				WHERE realm_id = :realmId
				  AND bucket_hour >= :startInclusive
				  AND bucket_hour < :endExclusive
				  AND connection_key <> ''
				""");
		appendKeyFilters(sql, clientKeys, connectionKeys);
		sql.append("""
				 GROUP BY connection_key
				 ORDER BY total_count DESC, connection_key ASC
				 LIMIT :limit
				""");

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId)
				.param("startInclusive", Timestamp.from(startInclusive))
				.param("endExclusive", Timestamp.from(endExclusive))
				.param("limit", Math.max(1, limit));
		spec = bindKeyFilters(spec, clientKeys, connectionKeys);

		return spec.query((rs, rowNum) -> new TopKeyRow(
				rs.getString("item_key"),
				rs.getLong("total_count")
		)).list();
	}

	public List<TopIpAggregateRow> findTopSourceIps(
			UUID realmId,
			Instant startInclusive,
			Instant endExclusive,
			List<String> clientKeys,
			Instant now,
			int limit
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT a.source_ip,
				       COALESCE(SUM(a.occurrence_count), 0) AS total_count,
				       EXISTS (
				           SELECT 1
				           FROM security_ip_blocks b
				           WHERE b.realm_id = :realmId
				             AND b.ip_address = a.source_ip
				             AND (b.expires_at IS NULL OR b.expires_at > :now)
				       ) AS actively_blocked
				FROM security_alerts a
				WHERE a.realm_id = :realmId
				  AND a.last_seen_at >= :startInclusive
				  AND a.last_seen_at < :endExclusive
				  AND a.source_ip IS NOT NULL
				  AND a.source_ip <> ''
				""");
		if (clientKeys != null && !clientKeys.isEmpty()) {
			sql.append(" AND a.client_key IN (:clientKeys)");
		}
		sql.append("""
				 GROUP BY a.source_ip
				 ORDER BY total_count DESC, a.source_ip ASC
				 LIMIT :limit
				""");

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId)
				.param("startInclusive", Timestamp.from(startInclusive))
				.param("endExclusive", Timestamp.from(endExclusive))
				.param("now", Timestamp.from(now))
				.param("limit", Math.max(1, limit));
		if (clientKeys != null && !clientKeys.isEmpty()) {
			spec = spec.param("clientKeys", clientKeys);
		}

		return spec.query((rs, rowNum) -> new TopIpAggregateRow(
				rs.getString("source_ip"),
				rs.getLong("total_count"),
				rs.getBoolean("actively_blocked")
		)).list();
	}

	public List<String> findDistinctClientKeys(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT DISTINCT client_key
				FROM security_metric_buckets
				WHERE realm_id = :realmId
				  AND client_key <> ''
				ORDER BY client_key ASC
				""")
				.param("realmId", realmId)
				.query(String.class)
				.list();
	}

	public List<String> findDistinctConnectionKeys(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT DISTINCT connection_key
				FROM security_metric_buckets
				WHERE realm_id = :realmId
				  AND connection_key <> ''
				ORDER BY connection_key ASC
				""")
				.param("realmId", realmId)
				.query(String.class)
				.list();
	}

	private static void appendKeyFilters(StringBuilder sql, List<String> clientKeys, List<String> connectionKeys) {
		if (clientKeys != null && !clientKeys.isEmpty()) {
			sql.append(" AND client_key IN (:clientKeys)");
		}
		if (connectionKeys != null && !connectionKeys.isEmpty()) {
			sql.append(" AND connection_key IN (:connectionKeys)");
		}
	}

	private static JdbcClient.StatementSpec bindKeyFilters(
			JdbcClient.StatementSpec spec,
			List<String> clientKeys,
			List<String> connectionKeys
	) {
		JdbcClient.StatementSpec bound = spec;
		if (clientKeys != null && !clientKeys.isEmpty()) {
			bound = bound.param("clientKeys", clientKeys);
		}
		if (connectionKeys != null && !connectionKeys.isEmpty()) {
			bound = bound.param("connectionKeys", connectionKeys);
		}
		return bound;
	}

	public record AggregatedBucketRow(Instant bucketStart, SecurityEventType eventType, long totalCount) {
	}

	public record TopKeyRow(String key, long totalCount) {
	}

	public record TopIpAggregateRow(String ipAddress, long totalCount, boolean activelyBlocked) {
	}

}
