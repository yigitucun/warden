package com.yigitucun.warden.attackprotection.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.SecurityMetricBucket;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class SecurityMetricBucketRepository {

	private final JdbcClient jdbcClient;

	public SecurityMetricBucketRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public void incrementBucket(
			UUID realmId,
			Instant eventTime,
			SecurityEventType eventType,
			String clientKey,
			String connectionKey
	) {
		this.jdbcClient.sql("""
				INSERT INTO security_metric_buckets (
				    realm_id, bucket_hour, event_type, client_key, connection_key, event_count
				)
				VALUES (
				    :realmId,
				    date_trunc('hour', CAST(:eventTime AS timestamptz) AT TIME ZONE 'UTC') AT TIME ZONE 'UTC',
				    :eventType,
				    :clientKey,
				    :connectionKey,
				    1
				)
				ON CONFLICT (realm_id, bucket_hour, event_type, client_key, connection_key)
				DO UPDATE SET event_count = security_metric_buckets.event_count + 1
				""")
				.param("realmId", realmId)
				.param("eventTime", Timestamp.from(eventTime))
				.param("eventType", eventType.name())
				.param("clientKey", clientKey)
				.param("connectionKey", connectionKey)
				.update();
	}

	public long sumCountByRealmAndType(UUID realmId, SecurityEventType eventType) {
		Long total = this.jdbcClient.sql("""
				SELECT COALESCE(SUM(event_count), 0)
				FROM security_metric_buckets
				WHERE realm_id = :realmId
				  AND event_type = :eventType
				""")
				.param("realmId", realmId)
				.param("eventType", eventType.name())
				.query(Long.class)
				.single();
		return total != null ? total : 0L;
	}

	public List<SecurityMetricBucket> findByRealm(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT realm_id, bucket_hour, event_type, client_key, connection_key, event_count
				FROM security_metric_buckets
				WHERE realm_id = :realmId
				ORDER BY bucket_hour DESC, event_type ASC
				""")
				.param("realmId", realmId)
				.query(SecurityMetricBucketRepository::mapRow)
				.list();
	}

	private static SecurityMetricBucket mapRow(ResultSet rs, int rowNum) throws SQLException {
		return new SecurityMetricBucket(
				rs.getObject("realm_id", UUID.class),
				rs.getTimestamp("bucket_hour").toInstant(),
				SecurityEventType.valueOf(rs.getString("event_type")),
				rs.getString("client_key"),
				rs.getString("connection_key"),
				rs.getLong("event_count")
		);
	}

}
