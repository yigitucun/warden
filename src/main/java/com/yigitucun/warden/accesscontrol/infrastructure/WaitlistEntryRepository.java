package com.yigitucun.warden.accesscontrol.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.domain.WaitlistEntry;
import com.yigitucun.warden.accesscontrol.domain.WaitlistStatus;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class WaitlistEntryRepository {

	private final JdbcClient jdbcClient;

	public WaitlistEntryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public long countByRealm(UUID realmId, @Nullable WaitlistStatus status, @Nullable String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		StringBuilder sql = new StringBuilder("""
				SELECT COUNT(*)
				FROM realm_waitlist_entries
				WHERE realm_id = :realmId
				""");
		if (status != null) {
			sql.append(" AND status = :status");
		}
		if (pattern != null) {
			sql.append(" AND (LOWER(email) LIKE :pattern ESCAPE '\\' OR LOWER(COALESCE(display_name, '')) LIKE :pattern ESCAPE '\\')");
		}

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId);
		if (status != null) {
			spec = spec.param("status", status.name());
		}
		if (pattern != null) {
			spec = spec.param("pattern", pattern);
		}
		Long count = spec.query(Long.class).single();
		return count != null ? count : 0L;
	}

	public List<WaitlistEntry> findPageByRealm(
			UUID realmId,
			@Nullable WaitlistStatus status,
			@Nullable String searchQuery,
			int limit,
			int offset
	) {
		String pattern = toLikePattern(searchQuery);
		StringBuilder sql = new StringBuilder("""
				SELECT id, realm_id, email, display_name, note, status,
				       reviewed_by, reviewed_by_name, reviewed_at, invitation_id,
				       created_at, updated_at
				FROM realm_waitlist_entries
				WHERE realm_id = :realmId
				""");
		if (status != null) {
			sql.append(" AND status = :status");
		}
		if (pattern != null) {
			sql.append(" AND (LOWER(email) LIKE :pattern ESCAPE '\\' OR LOWER(COALESCE(display_name, '')) LIKE :pattern ESCAPE '\\')");
		}
		sql.append(" ORDER BY created_at DESC, id DESC LIMIT :limit OFFSET :offset");

		JdbcClient.StatementSpec spec = this.jdbcClient.sql(sql.toString())
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset);
		if (status != null) {
			spec = spec.param("status", status.name());
		}
		if (pattern != null) {
			spec = spec.param("pattern", pattern);
		}
		return spec.query(WaitlistEntryRepository::mapRow).list();
	}

	public Optional<WaitlistEntry> findByRealmIdAndId(UUID realmId, UUID entryId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, email, display_name, note, status,
				       reviewed_by, reviewed_by_name, reviewed_at, invitation_id,
				       created_at, updated_at
				FROM realm_waitlist_entries
				WHERE realm_id = :realmId AND id = :entryId
				""")
				.param("realmId", realmId)
				.param("entryId", entryId)
				.query(WaitlistEntryRepository::mapRow)
				.optional();
	}

	public Optional<WaitlistEntry> findByRealmIdAndEmail(UUID realmId, String normalizedEmail) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, email, display_name, note, status,
				       reviewed_by, reviewed_by_name, reviewed_at, invitation_id,
				       created_at, updated_at
				FROM realm_waitlist_entries
				WHERE realm_id = :realmId AND email = :email
				""")
				.param("realmId", realmId)
				.param("email", normalizedEmail)
				.query(WaitlistEntryRepository::mapRow)
				.optional();
	}

	public Optional<WaitlistEntry> insertIfAbsent(
			UUID realmId,
			String normalizedEmail,
			@Nullable String displayName,
			@Nullable String note,
			Instant now
	) {
		return this.jdbcClient.sql("""
				INSERT INTO realm_waitlist_entries (
				    realm_id, email, display_name, note, status, created_at, updated_at
				)
				VALUES (
				    :realmId, :email, :displayName, :note, 'PENDING', :now, :now
				)
				ON CONFLICT (realm_id, email) DO NOTHING
				RETURNING id, realm_id, email, display_name, note, status,
				          reviewed_by, reviewed_by_name, reviewed_at, invitation_id,
				          created_at, updated_at
				""")
				.param("realmId", realmId)
				.param("email", normalizedEmail)
				.param("displayName", displayName)
				.param("note", note)
				.param("now", Timestamp.from(now))
				.query(WaitlistEntryRepository::mapRow)
				.optional();
	}

	public Optional<WaitlistEntry> markInvited(
			UUID realmId,
			UUID entryId,
			UUID invitationId,
			@Nullable UUID reviewedBy,
			@Nullable String reviewedByName,
			Instant now
	) {
		return this.jdbcClient.sql("""
				UPDATE realm_waitlist_entries
				SET status = 'INVITED',
				    invitation_id = :invitationId,
				    reviewed_by = :reviewedBy,
				    reviewed_by_name = :reviewedByName,
				    reviewed_at = :now,
				    updated_at = :now
				WHERE realm_id = :realmId
				  AND id = :entryId
				  AND status IN ('PENDING', 'APPROVED')
				RETURNING id, realm_id, email, display_name, note, status,
				          reviewed_by, reviewed_by_name, reviewed_at, invitation_id,
				          created_at, updated_at
				""")
				.param("realmId", realmId)
				.param("entryId", entryId)
				.param("invitationId", invitationId)
				.param("reviewedBy", reviewedBy)
				.param("reviewedByName", reviewedByName)
				.param("now", Timestamp.from(now))
				.query(WaitlistEntryRepository::mapRow)
				.optional();
	}

	public Optional<WaitlistEntry> markRejected(
			UUID realmId,
			UUID entryId,
			@Nullable UUID reviewedBy,
			@Nullable String reviewedByName,
			Instant now
	) {
		return this.jdbcClient.sql("""
				UPDATE realm_waitlist_entries
				SET status = 'REJECTED',
				    reviewed_by = :reviewedBy,
				    reviewed_by_name = :reviewedByName,
				    reviewed_at = :now,
				    updated_at = :now
				WHERE realm_id = :realmId
				  AND id = :entryId
				  AND status IN ('PENDING', 'APPROVED')
				RETURNING id, realm_id, email, display_name, note, status,
				          reviewed_by, reviewed_by_name, reviewed_at, invitation_id,
				          created_at, updated_at
				""")
				.param("realmId", realmId)
				.param("entryId", entryId)
				.param("reviewedBy", reviewedBy)
				.param("reviewedByName", reviewedByName)
				.param("now", Timestamp.from(now))
				.query(WaitlistEntryRepository::mapRow)
				.optional();
	}

	public int deleteByRealmIdAndId(UUID realmId, UUID entryId) {
		return this.jdbcClient.sql("""
				DELETE FROM realm_waitlist_entries
				WHERE realm_id = :realmId AND id = :entryId
				""")
				.param("realmId", realmId)
				.param("entryId", entryId)
				.update();
	}

	private static WaitlistEntry mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp reviewedAt = rs.getTimestamp("reviewed_at");
		Timestamp createdAt = rs.getTimestamp("created_at");
		Timestamp updatedAt = rs.getTimestamp("updated_at");
		return new WaitlistEntry(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("email"),
				rs.getString("display_name"),
				rs.getString("note"),
				WaitlistStatus.parse(rs.getString("status")),
				rs.getObject("reviewed_by", UUID.class),
				rs.getString("reviewed_by_name"),
				reviewedAt != null ? reviewedAt.toInstant() : null,
				rs.getObject("invitation_id", UUID.class),
				createdAt != null ? createdAt.toInstant() : Instant.EPOCH,
				updatedAt != null ? updatedAt.toInstant() : Instant.EPOCH
		);
	}

	private static @Nullable String toLikePattern(@Nullable String searchQuery) {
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
