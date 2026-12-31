package com.yigitucun.warden.attackprotection.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.SecurityAlert;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class SecurityAlertRepository {

	private final JdbcClient jdbcClient;

	public SecurityAlertRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<UUID> findOpenForDeduplication(
			UUID realmId,
			String alertType,
			String sourceIp,
			String subjectUsername,
			Instant windowStart
	) {
		return this.jdbcClient.sql("""
				SELECT id
				FROM security_alerts
				WHERE realm_id = :realmId
				  AND alert_type = :alertType
				  AND status = 'OPEN'
				  AND COALESCE(source_ip, '') = COALESCE(:sourceIp, '')
				  AND COALESCE(subject_username, '') = COALESCE(:subjectUsername, '')
				  AND last_seen_at >= :windowStart
				ORDER BY last_seen_at DESC
				LIMIT 1
				""")
				.param("realmId", realmId)
				.param("alertType", alertType)
				.param("sourceIp", sourceIp)
				.param("subjectUsername", subjectUsername)
				.param("windowStart", Timestamp.from(windowStart))
				.query(UUID.class)
				.optional();
	}

	public int bumpOccurrence(
			UUID realmId,
			UUID alertId,
			Instant now,
			String title,
			String summary,
			String metadataJson
	) {
		return this.jdbcClient.sql("""
				UPDATE security_alerts
				SET occurrence_count = occurrence_count + 1,
				    last_seen_at = :now,
				    title = COALESCE(:title, title),
				    summary = COALESCE(:summary, summary),
				    metadata_json = COALESCE(:metadataJson, metadata_json)
				WHERE realm_id = :realmId
				  AND id = :alertId
				""")
				.param("realmId", realmId)
				.param("alertId", alertId)
				.param("now", Timestamp.from(now))
				.param("title", title)
				.param("summary", summary)
				.param("metadataJson", metadataJson)
				.update();
	}

	public void upsertOpenAlert(SecurityAlert alert) {
		UUID id = alert.id() != null ? alert.id() : UUID.randomUUID();
		this.jdbcClient.sql("""
				INSERT INTO security_alerts (
				    id, realm_id, alert_type, severity, status, title, summary,
				    subject_username, source_ip, client_key, metadata_json,
				    occurrence_count, first_seen_at, last_seen_at,
				    acknowledged_by, acknowledged_at, resolved_by, resolved_at
				)
				VALUES (
				    :id, :realmId, :alertType, :severity, 'OPEN', :title, :summary,
				    :subjectUsername, :sourceIp, :clientKey, :metadataJson,
				    :occurrenceCount, :firstSeenAt, :lastSeenAt,
				    NULL, NULL, NULL, NULL
				)
				ON CONFLICT (
				    realm_id,
				    alert_type,
				    (COALESCE(source_ip, '')),
				    (COALESCE(subject_username, ''))
				)
				WHERE status = 'OPEN'
				DO UPDATE SET
				    occurrence_count = security_alerts.occurrence_count + 1,
				    last_seen_at = EXCLUDED.last_seen_at,
				    severity = EXCLUDED.severity,
				    title = COALESCE(EXCLUDED.title, security_alerts.title),
				    summary = COALESCE(EXCLUDED.summary, security_alerts.summary),
				    client_key = COALESCE(EXCLUDED.client_key, security_alerts.client_key),
				    metadata_json = COALESCE(EXCLUDED.metadata_json, security_alerts.metadata_json)
				""")
				.param("id", id)
				.param("realmId", alert.realmId())
				.param("alertType", alert.alertType())
				.param("severity", alert.severity().name())
				.param("title", alert.title())
				.param("summary", alert.summary())
				.param("subjectUsername", alert.subjectUsername())
				.param("sourceIp", alert.sourceIp())
				.param("clientKey", alert.clientKey())
				.param("metadataJson", alert.metadataJson())
				.param("occurrenceCount", Math.max(1L, alert.occurrenceCount()))
				.param("firstSeenAt", Timestamp.from(alert.firstSeenAt()))
				.param("lastSeenAt", Timestamp.from(alert.lastSeenAt()))
				.update();
	}

	public SecurityAlert insert(SecurityAlert alert) {
		UUID id = alert.id() != null ? alert.id() : UUID.randomUUID();
		this.jdbcClient.sql("""
				INSERT INTO security_alerts (
				    id, realm_id, alert_type, severity, status, title, summary,
				    subject_username, source_ip, client_key, metadata_json,
				    occurrence_count, first_seen_at, last_seen_at,
				    acknowledged_by, acknowledged_at, resolved_by, resolved_at
				)
				VALUES (
				    :id, :realmId, :alertType, :severity, :status, :title, :summary,
				    :subjectUsername, :sourceIp, :clientKey, :metadataJson,
				    :occurrenceCount, :firstSeenAt, :lastSeenAt,
				    :acknowledgedBy, :acknowledgedAt, :resolvedBy, :resolvedAt
				)
				""")
				.param("id", id)
				.param("realmId", alert.realmId())
				.param("alertType", alert.alertType())
				.param("severity", alert.severity().name())
				.param("status", alert.status().name())
				.param("title", alert.title())
				.param("summary", alert.summary())
				.param("subjectUsername", alert.subjectUsername())
				.param("sourceIp", alert.sourceIp())
				.param("clientKey", alert.clientKey())
				.param("metadataJson", alert.metadataJson())
				.param("occurrenceCount", alert.occurrenceCount())
				.param("firstSeenAt", Timestamp.from(alert.firstSeenAt()))
				.param("lastSeenAt", Timestamp.from(alert.lastSeenAt()))
				.param("acknowledgedBy", alert.acknowledgedBy())
				.param("acknowledgedAt", alert.acknowledgedAt() != null ? Timestamp.from(alert.acknowledgedAt()) : null)
				.param("resolvedBy", alert.resolvedBy())
				.param("resolvedAt", alert.resolvedAt() != null ? Timestamp.from(alert.resolvedAt()) : null)
				.update();
		return new SecurityAlert(
				id,
				alert.realmId(),
				alert.alertType(),
				alert.severity(),
				alert.status(),
				alert.title(),
				alert.summary(),
				alert.subjectUsername(),
				alert.sourceIp(),
				alert.clientKey(),
				alert.metadataJson(),
				alert.occurrenceCount(),
				alert.firstSeenAt(),
				alert.lastSeenAt(),
				alert.acknowledgedBy(),
				alert.acknowledgedAt(),
				alert.resolvedBy(),
				alert.resolvedAt()
		);
	}

	public Optional<SecurityAlert> findByRealmIdAndId(UUID realmId, UUID alertId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, alert_type, severity, status, title, summary,
				       subject_username, source_ip, client_key, metadata_json,
				       occurrence_count, first_seen_at, last_seen_at,
				       acknowledged_by, acknowledged_at, resolved_by, resolved_at
				FROM security_alerts
				WHERE realm_id = :realmId AND id = :alertId
				""")
				.param("realmId", realmId)
				.param("alertId", alertId)
				.query(SecurityAlertRepository::mapRow)
				.optional();
	}

	public long countOpenByRealm(UUID realmId) {
		Long count = this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM security_alerts
				WHERE realm_id = :realmId AND status = 'OPEN'
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
		return count != null ? count : 0L;
	}

	public List<String> findDistinctAlertTypes(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT DISTINCT alert_type
				FROM security_alerts
				WHERE realm_id = :realmId
				ORDER BY alert_type ASC
				""")
				.param("realmId", realmId)
				.query(String.class)
				.list();
	}

	public long countByRealm(
			UUID realmId,
			SecurityAlertStatus status,
			SecurityAlertSeverity severity,
			String alertType,
			String searchQuery
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT COUNT(*)
				FROM security_alerts
				WHERE realm_id = :realmId
				""");
		appendFilters(sql, status, severity, alertType, searchQuery);
		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId);
		spec = bindFilterParams(spec, status, severity, alertType, searchQuery);
		Long count = spec.query(Long.class).single();
		return count != null ? count : 0L;
	}

	public List<SecurityAlert> findPageByRealm(
			UUID realmId,
			SecurityAlertStatus status,
			SecurityAlertSeverity severity,
			String alertType,
			String searchQuery,
			int limit,
			int offset
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT id, realm_id, alert_type, severity, status, title, summary,
				       subject_username, source_ip, client_key, metadata_json,
				       occurrence_count, first_seen_at, last_seen_at,
				       acknowledged_by, acknowledged_at, resolved_by, resolved_at
				FROM security_alerts
				WHERE realm_id = :realmId
				""");
		appendFilters(sql, status, severity, alertType, searchQuery);
		sql.append(" ORDER BY last_seen_at DESC, id DESC LIMIT :limit OFFSET :offset");
		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset);
		spec = bindFilterParams(spec, status, severity, alertType, searchQuery);
		return spec.query(SecurityAlertRepository::mapRow).list();
	}

	public Optional<SecurityAlert> acknowledge(UUID realmId, UUID alertId, String actor, Instant now) {
		return this.jdbcClient.sql("""
				UPDATE security_alerts
				SET status = 'ACKNOWLEDGED',
				    acknowledged_by = :actor,
				    acknowledged_at = :now
				WHERE realm_id = :realmId
				  AND id = :alertId
				  AND status = 'OPEN'
				RETURNING id, realm_id, alert_type, severity, status, title, summary,
				          subject_username, source_ip, client_key, metadata_json,
				          occurrence_count, first_seen_at, last_seen_at,
				          acknowledged_by, acknowledged_at, resolved_by, resolved_at
				""")
				.param("realmId", realmId)
				.param("alertId", alertId)
				.param("actor", actor)
				.param("now", Timestamp.from(now))
				.query(SecurityAlertRepository::mapRow)
				.optional();
	}

	public Optional<SecurityAlert> resolve(UUID realmId, UUID alertId, String actor, Instant now) {
		return this.jdbcClient.sql("""
				UPDATE security_alerts
				SET status = 'RESOLVED',
				    resolved_by = :actor,
				    resolved_at = :now
				WHERE realm_id = :realmId
				  AND id = :alertId
				  AND status IN ('OPEN', 'ACKNOWLEDGED')
				RETURNING id, realm_id, alert_type, severity, status, title, summary,
				          subject_username, source_ip, client_key, metadata_json,
				          occurrence_count, first_seen_at, last_seen_at,
				          acknowledged_by, acknowledged_at, resolved_by, resolved_at
				""")
				.param("realmId", realmId)
				.param("alertId", alertId)
				.param("actor", actor)
				.param("now", Timestamp.from(now))
				.query(SecurityAlertRepository::mapRow)
				.optional();
	}

	private static void appendFilters(
			StringBuilder sql,
			SecurityAlertStatus status,
			SecurityAlertSeverity severity,
			String alertType,
			String searchQuery
	) {
		if (status != null) {
			sql.append(" AND status = :status");
		}
		if (severity != null) {
			sql.append(" AND severity = :severity");
		}
		if (alertType != null && !alertType.isBlank()) {
			sql.append(" AND alert_type = :alertType");
		}
		if (searchQuery != null && !searchQuery.isBlank()) {
			sql.append("""
					 AND (
					     COALESCE(source_ip, '') ILIKE :pattern ESCAPE '\\'
					     OR COALESCE(subject_username, '') ILIKE :pattern ESCAPE '\\'
					     OR title ILIKE :pattern ESCAPE '\\'
					     OR COALESCE(summary, '') ILIKE :pattern ESCAPE '\\'
					 )
					""");
		}
	}

	private static JdbcClient.StatementSpec bindFilterParams(
			JdbcClient.StatementSpec spec,
			SecurityAlertStatus status,
			SecurityAlertSeverity severity,
			String alertType,
			String searchQuery
	) {
		JdbcClient.StatementSpec bound = spec;
		if (status != null) {
			bound = bound.param("status", status.name());
		}
		if (severity != null) {
			bound = bound.param("severity", severity.name());
		}
		if (alertType != null && !alertType.isBlank()) {
			bound = bound.param("alertType", alertType.trim());
		}
		if (searchQuery != null && !searchQuery.isBlank()) {
			bound = bound.param("pattern", "%" + escapeLike(searchQuery.trim()) + "%");
		}
		return bound;
	}

	private static String escapeLike(String raw) {
		return raw.replace("\\", "\\\\")
				.replace("%", "\\%")
				.replace("_", "\\_");
	}

	public List<SecurityAlert> findByRealm(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, alert_type, severity, status, title, summary,
				       subject_username, source_ip, client_key, metadata_json,
				       occurrence_count, first_seen_at, last_seen_at,
				       acknowledged_by, acknowledged_at, resolved_by, resolved_at
				FROM security_alerts
				WHERE realm_id = :realmId
				ORDER BY last_seen_at DESC
				""")
				.param("realmId", realmId)
				.query(SecurityAlertRepository::mapRow)
				.list();
	}

	private static SecurityAlert mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp ackAt = rs.getTimestamp("acknowledged_at");
		Timestamp resAt = rs.getTimestamp("resolved_at");
		return new SecurityAlert(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("alert_type"),
				SecurityAlertSeverity.valueOf(rs.getString("severity")),
				SecurityAlertStatus.valueOf(rs.getString("status")),
				rs.getString("title"),
				rs.getString("summary"),
				rs.getString("subject_username"),
				rs.getString("source_ip"),
				rs.getString("client_key"),
				rs.getString("metadata_json"),
				rs.getLong("occurrence_count"),
				rs.getTimestamp("first_seen_at").toInstant(),
				rs.getTimestamp("last_seen_at").toInstant(),
				rs.getString("acknowledged_by"),
				ackAt != null ? ackAt.toInstant() : null,
				rs.getString("resolved_by"),
				resAt != null ? resAt.toInstant() : null
		);
	}

}
