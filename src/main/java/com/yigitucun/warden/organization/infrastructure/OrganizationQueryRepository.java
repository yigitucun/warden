package com.yigitucun.warden.organization.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.organization.application.OrganizationRoleSummary;
import com.yigitucun.warden.organization.application.OrganizationSummary;
import com.yigitucun.warden.organization.domain.OrganizationConnection;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationDomainStatus;
import com.yigitucun.warden.organization.domain.OrganizationMetadataEntry;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import com.yigitucun.warden.user.domain.User;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class OrganizationQueryRepository {

	private final JdbcClient jdbcClient;

	public OrganizationQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public boolean lockOrganizationRow(UUID realmId, UUID orgId) {
		return this.jdbcClient.sql("""
				SELECT id
				FROM organizations
				WHERE realm_id = :realmId AND id = :orgId
				FOR UPDATE
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.query(UUID.class)
				.optional()
				.isPresent();
	}

	public long countByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM organizations o
					WHERE o.realm_id = :realmId
					  AND (LOWER(o.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(o.display_name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(o.public_id) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM organizations o
				WHERE o.realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
	}

	public List<OrganizationSummary> findSummariesPageByRealm(
			UUID realmId,
			String searchQuery,
			int limit,
			int offset
	) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					WITH paged_orgs AS (
					    SELECT o.id, o.public_id, o.realm_id, o.name, o.display_name,
					           o.logo_url, o.primary_color, o.page_background_color,
					           o.third_party_access_policy, o.per_app_access_enabled,
					           o.created_at, o.updated_at
					    FROM organizations o
					    WHERE o.realm_id = :realmId
					      AND (LOWER(o.name) LIKE :pattern ESCAPE '\\'
					           OR LOWER(o.display_name) LIKE :pattern ESCAPE '\\'
					           OR LOWER(o.public_id) LIKE :pattern ESCAPE '\\')
					    ORDER BY LOWER(o.display_name) ASC, o.name ASC, o.id ASC
					    LIMIT :limit OFFSET :offset
					),
					member_counts AS (
					    SELECT om.organization_id, COUNT(*) AS member_count
					    FROM organization_members om
					    WHERE om.realm_id = :realmId
					      AND om.organization_id IN (SELECT id FROM paged_orgs)
					    GROUP BY om.organization_id
					),
					group_counts AS (
					    SELECT og.organization_id, COUNT(*) AS group_count
					    FROM organization_groups og
					    WHERE og.realm_id = :realmId
					      AND og.organization_id IN (SELECT id FROM paged_orgs)
					    GROUP BY og.organization_id
					),
					role_counts AS (
					    SELECT r.organization_id, COUNT(*) AS role_count
					    FROM organization_roles r
					    WHERE r.realm_id = :realmId
					      AND r.organization_id IN (SELECT id FROM paged_orgs)
					    GROUP BY r.organization_id
					),
					domain_counts AS (
					    SELECT d.organization_id, COUNT(*) AS domain_count
					    FROM organization_domains d
					    WHERE d.realm_id = :realmId
					      AND d.organization_id IN (SELECT id FROM paged_orgs)
					    GROUP BY d.organization_id
					)
					SELECT po.id, po.public_id, po.realm_id, po.name, po.display_name,
					       po.logo_url, po.primary_color, po.page_background_color,
					       po.third_party_access_policy, po.per_app_access_enabled,
					       COALESCE(mc.member_count, 0) AS member_count,
					       COALESCE(gc.group_count, 0) AS group_count,
					       COALESCE(rc.role_count, 0) AS role_count,
					       COALESCE(dc.domain_count, 0) AS domain_count,
					       po.created_at, po.updated_at
					FROM paged_orgs po
					LEFT JOIN member_counts mc ON mc.organization_id = po.id
					LEFT JOIN group_counts gc ON gc.organization_id = po.id
					LEFT JOIN role_counts rc ON rc.organization_id = po.id
					LEFT JOIN domain_counts dc ON dc.organization_id = po.id
					ORDER BY LOWER(po.display_name) ASC, po.name ASC, po.id ASC
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapSummaryRow)
					.list();
		}
		return this.jdbcClient.sql("""
				WITH paged_orgs AS (
				    SELECT o.id, o.public_id, o.realm_id, o.name, o.display_name,
				           o.logo_url, o.primary_color, o.page_background_color,
				           o.third_party_access_policy, o.per_app_access_enabled,
				           o.created_at, o.updated_at
				    FROM organizations o
				    WHERE o.realm_id = :realmId
				    ORDER BY LOWER(o.display_name) ASC, o.name ASC, o.id ASC
				    LIMIT :limit OFFSET :offset
				),
				member_counts AS (
				    SELECT om.organization_id, COUNT(*) AS member_count
				    FROM organization_members om
				    WHERE om.realm_id = :realmId
				      AND om.organization_id IN (SELECT id FROM paged_orgs)
				    GROUP BY om.organization_id
				),
				group_counts AS (
				    SELECT og.organization_id, COUNT(*) AS group_count
				    FROM organization_groups og
				    WHERE og.realm_id = :realmId
				      AND og.organization_id IN (SELECT id FROM paged_orgs)
				    GROUP BY og.organization_id
				),
				role_counts AS (
				    SELECT r.organization_id, COUNT(*) AS role_count
				    FROM organization_roles r
				    WHERE r.realm_id = :realmId
				      AND r.organization_id IN (SELECT id FROM paged_orgs)
				    GROUP BY r.organization_id
				),
				domain_counts AS (
				    SELECT d.organization_id, COUNT(*) AS domain_count
				    FROM organization_domains d
				    WHERE d.realm_id = :realmId
				      AND d.organization_id IN (SELECT id FROM paged_orgs)
				    GROUP BY d.organization_id
				)
				SELECT po.id, po.public_id, po.realm_id, po.name, po.display_name,
				       po.logo_url, po.primary_color, po.page_background_color,
				       po.third_party_access_policy, po.per_app_access_enabled,
				       COALESCE(mc.member_count, 0) AS member_count,
				       COALESCE(gc.group_count, 0) AS group_count,
				       COALESCE(rc.role_count, 0) AS role_count,
				       COALESCE(dc.domain_count, 0) AS domain_count,
				       po.created_at, po.updated_at
				FROM paged_orgs po
				LEFT JOIN member_counts mc ON mc.organization_id = po.id
				LEFT JOIN group_counts gc ON gc.organization_id = po.id
				LEFT JOIN role_counts rc ON rc.organization_id = po.id
				LEFT JOIN domain_counts dc ON dc.organization_id = po.id
				ORDER BY LOWER(po.display_name) ASC, po.name ASC, po.id ASC
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapSummaryRow)
				.list();
	}

	// --- Metadata ---

	public List<OrganizationMetadataEntry> findMetadata(UUID realmId, UUID orgId) {
		return this.jdbcClient.sql("""
				SELECT organization_id, realm_id, meta_key, meta_value, updated_at
				FROM organization_metadata
				WHERE realm_id = :realmId AND organization_id = :orgId
				ORDER BY meta_key ASC
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.query((rs, rowNum) -> new OrganizationMetadataEntry(
						rs.getObject("organization_id", UUID.class),
						rs.getObject("realm_id", UUID.class),
						rs.getString("meta_key"),
						rs.getString("meta_value"),
						rs.getTimestamp("updated_at").toInstant()
				))
				.list();
	}

	public Map<String, String> findMetadataMap(UUID realmId, UUID orgId) {
		Map<String, String> metadata = new LinkedHashMap<>();
		for (OrganizationMetadataEntry entry : findMetadata(realmId, orgId)) {
			metadata.put(entry.metaKey(), entry.metaValue());
		}
		return metadata;
	}

	public long countMetadata(UUID realmId, UUID orgId) {
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM organization_metadata
				WHERE realm_id = :realmId AND organization_id = :orgId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.query(Long.class)
				.single();
	}

	public boolean metadataKeyExists(UUID realmId, UUID orgId, String key) {
		return this.jdbcClient.sql("""
				SELECT 1
				FROM organization_metadata
				WHERE realm_id = :realmId AND organization_id = :orgId AND meta_key = :key
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("key", key)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public void upsertMetadata(UUID realmId, UUID orgId, String key, String value, Instant now) {
		this.jdbcClient.sql("""
				INSERT INTO organization_metadata (organization_id, realm_id, meta_key, meta_value, updated_at)
				VALUES (:orgId, :realmId, :key, :value, :updatedAt)
				ON CONFLICT (organization_id, meta_key) DO UPDATE
				SET meta_value = EXCLUDED.meta_value,
				    updated_at = EXCLUDED.updated_at
				WHERE organization_metadata.realm_id = EXCLUDED.realm_id
				""")
				.param("orgId", orgId)
				.param("realmId", realmId)
				.param("key", key)
				.param("value", value)
				.param("updatedAt", Timestamp.from(now))
				.update();
	}

	public boolean deleteMetadata(UUID realmId, UUID orgId, String key) {
		return this.jdbcClient.sql("""
				DELETE FROM organization_metadata
				WHERE realm_id = :realmId AND organization_id = :orgId AND meta_key = :key
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("key", key)
				.update() > 0;
	}

	public void deleteAllMetadata(UUID realmId, UUID orgId) {
		this.jdbcClient.sql("""
				DELETE FROM organization_metadata
				WHERE realm_id = :realmId AND organization_id = :orgId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.update();
	}

	// --- Roles ---

	public List<OrganizationRoleSummary> findRoleSummaries(UUID realmId, UUID orgId) {
		return this.jdbcClient.sql("""
				WITH member_counts AS (
				    SELECT omr.role_id, COUNT(*) AS member_count
				    FROM organization_member_roles omr
				    WHERE omr.realm_id = :realmId AND omr.organization_id = :orgId
				    GROUP BY omr.role_id
				),
				group_counts AS (
				    SELECT ogr.role_id, COUNT(*) AS group_count
				    FROM organization_group_roles ogr
				    WHERE ogr.realm_id = :realmId AND ogr.organization_id = :orgId
				    GROUP BY ogr.role_id
				)
				SELECT r.id, r.realm_id, r.organization_id, r.name, r.description, r.created_at, r.updated_at,
				       COALESCE(mc.member_count, 0) AS member_count,
				       COALESCE(gc.group_count, 0) AS group_count
				FROM organization_roles r
				LEFT JOIN member_counts mc ON mc.role_id = r.id
				LEFT JOIN group_counts gc ON gc.role_id = r.id
				WHERE r.realm_id = :realmId AND r.organization_id = :orgId
				ORDER BY r.name ASC, r.id ASC
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.query((rs, rowNum) -> new OrganizationRoleSummary(
						mapRoleRow(rs),
						rs.getLong("member_count"),
						rs.getLong("group_count")
				))
				.list();
	}

	public List<OrganizationRole> findRolesByIds(UUID realmId, UUID orgId, Collection<UUID> roleIds) {
		if (roleIds == null || roleIds.isEmpty()) {
			return List.of();
		}
		return this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, name, description, created_at, updated_at
				FROM organization_roles
				WHERE realm_id = :realmId
				  AND organization_id = :orgId
				  AND id IN (:roleIds)
				ORDER BY name ASC, id ASC
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("roleIds", roleIds)
				.query((rs, rowNum) -> mapRoleRow(rs))
				.list();
	}

	// --- Members ---

	public boolean addMember(UUID realmId, UUID orgId, UUID userId, Instant now) {
		return this.jdbcClient.sql("""
				INSERT INTO organization_members (realm_id, organization_id, user_id, created_at)
				VALUES (:realmId, :orgId, :userId, :createdAt)
				ON CONFLICT (organization_id, user_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.param("createdAt", Timestamp.from(now))
				.update() > 0;
	}

	public boolean isDirectMember(UUID realmId, UUID orgId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT 1
				FROM organization_members om
				INNER JOIN organizations o ON o.id = om.organization_id AND o.realm_id = om.realm_id
				WHERE om.realm_id = :realmId
				  AND om.organization_id = :orgId
				  AND om.user_id = :userId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public boolean isEffectiveMember(UUID realmId, UUID orgId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT 1
				WHERE EXISTS (
				    SELECT 1
				    FROM organization_members om
				    INNER JOIN organizations o ON o.id = om.organization_id AND o.realm_id = om.realm_id
				    WHERE om.realm_id = :realmId
				      AND om.organization_id = :orgId
				      AND om.user_id = :userId
				)
				OR EXISTS (
				    SELECT 1
				    FROM organization_groups og
				    INNER JOIN organizations o ON o.id = og.organization_id AND o.realm_id = og.realm_id
				    INNER JOIN user_groups ug ON ug.group_id = og.group_id AND ug.realm_id = og.realm_id
				    WHERE og.realm_id = :realmId
				      AND og.organization_id = :orgId
				      AND ug.user_id = :userId
				)
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public boolean removeMember(UUID realmId, UUID orgId, UUID userId) {
		return this.jdbcClient.sql("""
				DELETE FROM organization_members
				WHERE realm_id = :realmId AND organization_id = :orgId AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.update() > 0;
	}

	public Optional<OrganizationMemberRow> findMemberRow(UUID realmId, UUID orgId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
				       u.enabled, u.email_verified, u.email_mfa_enabled,
				       u.failed_login_attempts, u.locked_until, u.last_failed_login_at,
				       u.created_at, u.updated_at,
				       om.created_at AS joined_at
				FROM organization_members om
				INNER JOIN users u ON u.id = om.user_id AND u.realm_id = om.realm_id
				WHERE om.realm_id = :realmId
				  AND om.organization_id = :orgId
				  AND om.user_id = :userId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.query((rs, rowNum) -> new OrganizationMemberRow(
						mapUserRow(rs),
						rs.getTimestamp("joined_at").toInstant()
				))
				.optional();
	}

	public long countMembers(UUID realmId, UUID orgId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM organization_members om
					INNER JOIN users u ON u.id = om.user_id AND u.realm_id = om.realm_id
					WHERE om.realm_id = :realmId
					  AND om.organization_id = :orgId
					  AND (LOWER(u.username) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.email, '')) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.first_name, '')) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.last_name, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("orgId", orgId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM organization_members om
				INNER JOIN users u ON u.id = om.user_id AND u.realm_id = om.realm_id
				WHERE om.realm_id = :realmId
				  AND om.organization_id = :orgId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.query(Long.class)
				.single();
	}

	public List<OrganizationMemberRow> findMembersPage(
			UUID realmId,
			UUID orgId,
			String searchQuery,
			int limit,
			int offset
	) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
					       u.enabled, u.email_verified, u.email_mfa_enabled,
					       u.failed_login_attempts, u.locked_until, u.last_failed_login_at,
					       u.created_at, u.updated_at,
					       om.created_at AS joined_at
					FROM organization_members om
					INNER JOIN users u ON u.id = om.user_id AND u.realm_id = om.realm_id
					WHERE om.realm_id = :realmId
					  AND om.organization_id = :orgId
					  AND (LOWER(u.username) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.email, '')) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.first_name, '')) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(u.last_name, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY u.username ASC, u.id ASC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("orgId", orgId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query((rs, rowNum) -> new OrganizationMemberRow(
							mapUserRow(rs),
							rs.getTimestamp("joined_at").toInstant()
					))
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
				       u.enabled, u.email_verified, u.email_mfa_enabled,
				       u.failed_login_attempts, u.locked_until, u.last_failed_login_at,
				       u.created_at, u.updated_at,
				       om.created_at AS joined_at
				FROM organization_members om
				INNER JOIN users u ON u.id = om.user_id AND u.realm_id = om.realm_id
				WHERE om.realm_id = :realmId
				  AND om.organization_id = :orgId
				ORDER BY u.username ASC, u.id ASC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("limit", limit)
				.param("offset", offset)
				.query((rs, rowNum) -> new OrganizationMemberRow(
						mapUserRow(rs),
						rs.getTimestamp("joined_at").toInstant()
				))
				.list();
	}

	public Map<UUID, List<OrganizationRole>> findDirectRolesByMembers(
			UUID realmId,
			UUID orgId,
			Collection<UUID> userIds
	) {
		if (userIds == null || userIds.isEmpty()) {
			return Map.of();
		}
		Map<UUID, List<OrganizationRole>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT omr.user_id,
				       r.id, r.realm_id, r.organization_id, r.name, r.description, r.created_at, r.updated_at
				FROM organization_member_roles omr
				INNER JOIN organization_roles r
				        ON r.id = omr.role_id AND r.organization_id = omr.organization_id AND r.realm_id = omr.realm_id
				WHERE omr.realm_id = :realmId
				  AND omr.organization_id = :orgId
				  AND omr.user_id IN (:userIds)
				ORDER BY omr.user_id ASC, r.name ASC, r.id ASC
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userIds", userIds)
				.query(rs -> {
					UUID userId = rs.getObject("user_id", UUID.class);
					result.computeIfAbsent(userId, ignored -> new ArrayList<>()).add(mapRoleRow(rs));
				});
		return result;
	}

	public Map<UUID, List<OrganizationRole>> findInheritedRolesByMembers(
			UUID realmId,
			UUID orgId,
			Collection<UUID> userIds
	) {
		if (userIds == null || userIds.isEmpty()) {
			return Map.of();
		}
		Map<UUID, List<OrganizationRole>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT DISTINCT ug.user_id,
				       r.id, r.realm_id, r.organization_id, r.name, r.description, r.created_at, r.updated_at
				FROM user_groups ug
				INNER JOIN organization_groups og
				        ON og.group_id = ug.group_id AND og.realm_id = ug.realm_id
				INNER JOIN organization_group_roles ogr
				        ON ogr.group_id = og.group_id AND ogr.organization_id = og.organization_id AND ogr.realm_id = og.realm_id
				INNER JOIN organization_roles r
				        ON r.id = ogr.role_id AND r.organization_id = ogr.organization_id AND r.realm_id = ogr.realm_id
				WHERE og.realm_id = :realmId
				  AND og.organization_id = :orgId
				  AND ug.user_id IN (:userIds)
				ORDER BY ug.user_id ASC, r.name ASC, r.id ASC
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userIds", userIds)
				.query(rs -> {
					UUID userId = rs.getObject("user_id", UUID.class);
					result.computeIfAbsent(userId, ignored -> new ArrayList<>()).add(mapRoleRow(rs));
				});
		return result;
	}

	public List<OrganizationRole> findDirectRolesForMember(UUID realmId, UUID orgId, UUID userId) {
		return findDirectRolesByMembers(realmId, orgId, List.of(userId))
				.getOrDefault(userId, List.of());
	}

	public List<OrganizationRole> findInheritedRolesForMember(UUID realmId, UUID orgId, UUID userId) {
		return findInheritedRolesByMembers(realmId, orgId, List.of(userId))
				.getOrDefault(userId, List.of());
	}

	public List<String> findEffectiveOrgRoleNames(UUID realmId, UUID orgId, UUID userId) {
		return this.jdbcClient.sql("""
				SELECT role_name
				FROM (
				    SELECT r.name AS role_name
				    FROM organization_member_roles omr
				    INNER JOIN organization_roles r
				            ON r.id = omr.role_id AND r.organization_id = omr.organization_id AND r.realm_id = omr.realm_id
				    WHERE omr.realm_id = :realmId
				      AND omr.organization_id = :orgId
				      AND omr.user_id = :userId
				    UNION
				    SELECT r.name AS role_name
				    FROM user_groups ug
				    INNER JOIN organization_groups og
				            ON og.group_id = ug.group_id AND og.realm_id = ug.realm_id
				    INNER JOIN organization_group_roles ogr
				            ON ogr.group_id = og.group_id AND ogr.organization_id = og.organization_id AND ogr.realm_id = og.realm_id
				    INNER JOIN organization_roles r
				            ON r.id = ogr.role_id AND r.organization_id = ogr.organization_id AND r.realm_id = ogr.realm_id
				    WHERE og.realm_id = :realmId
				      AND og.organization_id = :orgId
				      AND ug.user_id = :userId
				) effective_roles
				ORDER BY role_name ASC
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.query(String.class)
				.list();
	}

	public void addMemberRole(UUID realmId, UUID orgId, UUID userId, UUID roleId, Instant now) {
		this.jdbcClient.sql("""
				INSERT INTO organization_member_roles (realm_id, organization_id, user_id, role_id, assigned_at)
				VALUES (:realmId, :orgId, :userId, :roleId, :assignedAt)
				ON CONFLICT (organization_id, user_id, role_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.param("roleId", roleId)
				.param("assignedAt", Timestamp.from(now))
				.update();
	}

	public boolean removeMemberRole(UUID realmId, UUID orgId, UUID userId, UUID roleId) {
		return this.jdbcClient.sql("""
				DELETE FROM organization_member_roles
				WHERE realm_id = :realmId
				  AND organization_id = :orgId
				  AND user_id = :userId
				  AND role_id = :roleId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.param("roleId", roleId)
				.update() > 0;
	}

	public void deleteAllMemberRoles(UUID realmId, UUID orgId, UUID userId) {
		this.jdbcClient.sql("""
				DELETE FROM organization_member_roles
				WHERE realm_id = :realmId AND organization_id = :orgId AND user_id = :userId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.update();
	}

	public List<User> findMemberCandidates(UUID realmId, UUID orgId, String searchQuery, int limit) {
		PrefixRange range = toPrefixRange(searchQuery);
		if (range != null) {
			if (range.upperBound() != null) {
				// Use text_pattern_ops operators (~>=~, ~<~) and matching COLLATE "C" ordering so
				// PostgreSQL uses both V40 prefix indexes on both custom and generic prepared-statement plans.
				return this.jdbcClient.sql("""
						SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
						       u.enabled, u.email_verified, u.email_mfa_enabled,
						       u.failed_login_attempts, u.locked_until, u.last_failed_login_at,
						       u.created_at, u.updated_at
						FROM users u
						WHERE u.realm_id = :realmId
						  AND NOT EXISTS (
						      SELECT 1
						      FROM organization_members om
						      WHERE om.realm_id = u.realm_id
						        AND om.organization_id = :orgId
						        AND om.user_id = u.id
						  )
						  AND (
						      (LOWER(u.username) ~>=~ :lowerBound AND LOWER(u.username) ~<~ :upperBound)
						      OR (u.email IS NOT NULL AND LOWER(u.email) ~>=~ :lowerBound AND LOWER(u.email) ~<~ :upperBound)
						  )
						ORDER BY LOWER(u.username) COLLATE "C" ASC, u.id ASC
						LIMIT :limit
						""")
						.param("realmId", realmId)
						.param("orgId", orgId)
						.param("lowerBound", range.lowerBound())
						.param("upperBound", range.upperBound())
						.param("limit", limit)
						.query((rs, rowNum) -> mapUserRow(rs))
						.list();
			}
			return this.jdbcClient.sql("""
					SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
					       u.enabled, u.email_verified, u.email_mfa_enabled,
					       u.failed_login_attempts, u.locked_until, u.last_failed_login_at,
					       u.created_at, u.updated_at
					FROM users u
					WHERE u.realm_id = :realmId
					  AND NOT EXISTS (
					      SELECT 1
					      FROM organization_members om
					      WHERE om.realm_id = u.realm_id
					        AND om.organization_id = :orgId
					        AND om.user_id = u.id
					  )
					  AND (
					      LOWER(u.username) ~>=~ :lowerBound
					      OR (u.email IS NOT NULL AND LOWER(u.email) ~>=~ :lowerBound)
					  )
					ORDER BY LOWER(u.username) COLLATE "C" ASC, u.id ASC
					LIMIT :limit
					""")
					.param("realmId", realmId)
					.param("orgId", orgId)
					.param("lowerBound", range.lowerBound())
					.param("limit", limit)
					.query((rs, rowNum) -> mapUserRow(rs))
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT u.id, u.realm_id, u.username, u.email, u.first_name, u.last_name,
				       u.enabled, u.email_verified, u.email_mfa_enabled,
				       u.failed_login_attempts, u.locked_until, u.last_failed_login_at,
				       u.created_at, u.updated_at
				FROM users u
				WHERE u.realm_id = :realmId
				  AND NOT EXISTS (
				      SELECT 1
				      FROM organization_members om
				      WHERE om.realm_id = u.realm_id
				        AND om.organization_id = :orgId
				        AND om.user_id = u.id
				  )
				ORDER BY u.username ASC, u.id ASC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("limit", limit)
				.query((rs, rowNum) -> mapUserRow(rs))
				.list();
	}

	// --- Groups ---

	public boolean linkGroup(UUID realmId, UUID orgId, UUID groupId, Instant now) {
		return this.jdbcClient.sql("""
				INSERT INTO organization_groups (realm_id, organization_id, group_id, created_at)
				VALUES (:realmId, :orgId, :groupId, :createdAt)
				ON CONFLICT (organization_id, group_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("groupId", groupId)
				.param("createdAt", Timestamp.from(now))
				.update() > 0;
	}

	public boolean isGroupLinked(UUID realmId, UUID orgId, UUID groupId) {
		return this.jdbcClient.sql("""
				SELECT 1
				FROM organization_groups
				WHERE realm_id = :realmId AND organization_id = :orgId AND group_id = :groupId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("groupId", groupId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public boolean unlinkGroup(UUID realmId, UUID orgId, UUID groupId) {
		return this.jdbcClient.sql("""
				DELETE FROM organization_groups
				WHERE realm_id = :realmId AND organization_id = :orgId AND group_id = :groupId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("groupId", groupId)
				.update() > 0;
	}

	public List<OrganizationGroupRow> findLinkedGroups(UUID realmId, UUID orgId) {
		return this.jdbcClient.sql("""
				WITH member_counts AS (
				    SELECT ug.group_id, COUNT(*) AS member_count
				    FROM user_groups ug
				    INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				    WHERE ug.realm_id = :realmId
				      AND ug.group_id IN (
				          SELECT og2.group_id FROM organization_groups og2
				          WHERE og2.realm_id = :realmId AND og2.organization_id = :orgId
				      )
				    GROUP BY ug.group_id
				)
				SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at,
				       og.created_at AS linked_at,
				       COALESCE(mc.member_count, 0) AS member_count
				FROM organization_groups og
				INNER JOIN groups g ON g.id = og.group_id AND g.realm_id = og.realm_id
				LEFT JOIN member_counts mc ON mc.group_id = g.id
				WHERE og.realm_id = :realmId AND og.organization_id = :orgId
				ORDER BY g.name ASC, g.id ASC
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.query((rs, rowNum) -> new OrganizationGroupRow(
						mapGroupRow(rs),
						rs.getTimestamp("linked_at").toInstant(),
						rs.getLong("member_count")
				))
				.list();
	}

	public Optional<OrganizationGroupRow> findLinkedGroupRow(UUID realmId, UUID orgId, UUID groupId) {
		return this.jdbcClient.sql("""
				SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at,
				       og.created_at AS linked_at,
				       (SELECT COUNT(*)
				        FROM user_groups ug
				        INNER JOIN users u ON u.id = ug.user_id AND u.realm_id = ug.realm_id
				        WHERE ug.realm_id = :realmId AND ug.group_id = g.id) AS member_count
				FROM organization_groups og
				INNER JOIN groups g ON g.id = og.group_id AND g.realm_id = og.realm_id
				WHERE og.realm_id = :realmId
				  AND og.organization_id = :orgId
				  AND og.group_id = :groupId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("groupId", groupId)
				.query((rs, rowNum) -> new OrganizationGroupRow(
						mapGroupRow(rs),
						rs.getTimestamp("linked_at").toInstant(),
						rs.getLong("member_count")
				))
				.optional();
	}

	public Map<UUID, List<OrganizationRole>> findRolesByLinkedGroups(UUID realmId, UUID orgId) {
		Map<UUID, List<OrganizationRole>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT ogr.group_id,
				       r.id, r.realm_id, r.organization_id, r.name, r.description, r.created_at, r.updated_at
				FROM organization_group_roles ogr
				INNER JOIN organization_roles r
				        ON r.id = ogr.role_id AND r.organization_id = ogr.organization_id AND r.realm_id = ogr.realm_id
				WHERE ogr.realm_id = :realmId
				  AND ogr.organization_id = :orgId
				ORDER BY ogr.group_id ASC, r.name ASC, r.id ASC
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.query(rs -> {
					UUID groupId = rs.getObject("group_id", UUID.class);
					result.computeIfAbsent(groupId, ignored -> new ArrayList<>()).add(mapRoleRow(rs));
				});
		return result;
	}

	public List<OrganizationRole> findRolesForLinkedGroup(UUID realmId, UUID orgId, UUID groupId) {
		return this.jdbcClient.sql("""
				SELECT r.id, r.realm_id, r.organization_id, r.name, r.description, r.created_at, r.updated_at
				FROM organization_group_roles ogr
				INNER JOIN organization_roles r
				        ON r.id = ogr.role_id AND r.organization_id = ogr.organization_id AND r.realm_id = ogr.realm_id
				WHERE ogr.realm_id = :realmId
				  AND ogr.organization_id = :orgId
				  AND ogr.group_id = :groupId
				ORDER BY r.name ASC, r.id ASC
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("groupId", groupId)
				.query((rs, rowNum) -> mapRoleRow(rs))
				.list();
	}

	public void addGroupRole(UUID realmId, UUID orgId, UUID groupId, UUID roleId, Instant now) {
		this.jdbcClient.sql("""
				INSERT INTO organization_group_roles (realm_id, organization_id, group_id, role_id, assigned_at)
				VALUES (:realmId, :orgId, :groupId, :roleId, :assignedAt)
				ON CONFLICT (organization_id, group_id, role_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("groupId", groupId)
				.param("roleId", roleId)
				.param("assignedAt", Timestamp.from(now))
				.update();
	}

	public boolean removeGroupRole(UUID realmId, UUID orgId, UUID groupId, UUID roleId) {
		return this.jdbcClient.sql("""
				DELETE FROM organization_group_roles
				WHERE realm_id = :realmId
				  AND organization_id = :orgId
				  AND group_id = :groupId
				  AND role_id = :roleId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("groupId", groupId)
				.param("roleId", roleId)
				.update() > 0;
	}

	public void deleteAllGroupRoles(UUID realmId, UUID orgId, UUID groupId) {
		this.jdbcClient.sql("""
				DELETE FROM organization_group_roles
				WHERE realm_id = :realmId AND organization_id = :orgId AND group_id = :groupId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("groupId", groupId)
				.update();
	}

	public List<Group> findGroupCandidates(UUID realmId, UUID orgId, String searchQuery, int limit) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
					FROM groups g
					WHERE g.realm_id = :realmId
					  AND NOT EXISTS (
					      SELECT 1
					      FROM organization_groups og
					      WHERE og.realm_id = g.realm_id
					        AND og.organization_id = :orgId
					        AND og.group_id = g.id
					  )
					  AND (LOWER(g.name) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(g.description, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY g.name ASC, g.id ASC
					LIMIT :limit
					""")
					.param("realmId", realmId)
					.param("orgId", orgId)
					.param("pattern", pattern)
					.param("limit", limit)
					.query((rs, rowNum) -> mapGroupRow(rs))
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT g.id, g.realm_id, g.name, g.description, g.created_at, g.updated_at
				FROM groups g
				WHERE g.realm_id = :realmId
				  AND NOT EXISTS (
				      SELECT 1
				      FROM organization_groups og
				      WHERE og.realm_id = g.realm_id
				        AND og.organization_id = :orgId
				        AND og.group_id = g.id
				  )
				ORDER BY g.name ASC, g.id ASC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("limit", limit)
				.query((rs, rowNum) -> mapGroupRow(rs))
				.list();
	}

	// --- Connections ---

	public Optional<OrganizationConnection> findNonIdpConnection(
			UUID realmId,
			UUID orgId,
			ClientConnectionType type
	) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, connection_type, idp_id, enabled, created_at, updated_at
				FROM organization_connections
				WHERE realm_id = :realmId
				  AND organization_id = :orgId
				  AND connection_type = :connectionType
				  AND idp_id IS NULL
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("connectionType", type.name())
				.query(this::mapConnectionRow)
				.optional();
	}

	public Optional<OrganizationConnection> findIdpConnection(UUID realmId, UUID orgId, UUID idpId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, connection_type, idp_id, enabled, created_at, updated_at
				FROM organization_connections
				WHERE realm_id = :realmId
				  AND organization_id = :orgId
				  AND connection_type = 'IDP'
				  AND idp_id = :idpId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("idpId", idpId)
				.query(this::mapConnectionRow)
				.optional();
	}

	public boolean isConnectionEnabled(
			UUID realmId,
			UUID orgId,
			ClientConnectionType type,
			UUID idpId
	) {
		if (type == ClientConnectionType.IDP) {
			if (idpId == null) {
				return false;
			}
			return this.jdbcClient.sql("""
					SELECT 1
					FROM organization_connections
					WHERE realm_id = :realmId
					  AND organization_id = :orgId
					  AND connection_type = 'IDP'
					  AND idp_id = :idpId
					  AND enabled = TRUE
					""")
					.param("realmId", realmId)
					.param("orgId", orgId)
					.param("idpId", idpId)
					.query(Integer.class)
					.optional()
					.isPresent();
		}
		return this.jdbcClient.sql("""
				SELECT 1
				FROM organization_connections
				WHERE realm_id = :realmId
				  AND organization_id = :orgId
				  AND connection_type = :connectionType
				  AND idp_id IS NULL
				  AND enabled = TRUE
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("connectionType", type.name())
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	// --- Applications ---

	public boolean addApplication(UUID realmId, UUID orgId, UUID registeredClientId, Instant now) {
		return this.jdbcClient.sql("""
				INSERT INTO organization_applications (realm_id, organization_id, registered_client_id, created_at)
				VALUES (:realmId, :orgId, :clientId, :createdAt)
				ON CONFLICT (organization_id, registered_client_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("clientId", registeredClientId)
				.param("createdAt", Timestamp.from(now))
				.update() > 0;
	}

	public boolean removeApplication(UUID realmId, UUID orgId, UUID registeredClientId) {
		return this.jdbcClient.sql("""
				DELETE FROM organization_applications
				WHERE realm_id = :realmId
				  AND organization_id = :orgId
				  AND registered_client_id = :clientId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("clientId", registeredClientId)
				.update() > 0;
	}

	public boolean isApplicationLinked(UUID realmId, UUID orgId, UUID registeredClientId) {
		return this.jdbcClient.sql("""
				SELECT 1
				FROM organization_applications
				WHERE realm_id = :realmId
				  AND organization_id = :orgId
				  AND registered_client_id = :clientId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("clientId", registeredClientId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public Set<UUID> findLinkedApplicationIds(UUID realmId, UUID orgId) {
		List<UUID> ids = this.jdbcClient.sql("""
				SELECT registered_client_id
				FROM organization_applications
				WHERE realm_id = :realmId AND organization_id = :orgId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.query(UUID.class)
				.list();
		return new LinkedHashSet<>(ids);
	}

	// --- M2M Access ---

	public boolean grantM2mAccess(UUID realmId, UUID orgId, UUID registeredClientId, Instant now) {
		return this.jdbcClient.sql("""
				INSERT INTO organization_m2m_access (realm_id, organization_id, registered_client_id, created_at)
				VALUES (:realmId, :orgId, :clientId, :createdAt)
				ON CONFLICT (organization_id, registered_client_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("clientId", registeredClientId)
				.param("createdAt", Timestamp.from(now))
				.update() > 0;
	}

	public boolean revokeM2mAccess(UUID realmId, UUID orgId, UUID registeredClientId) {
		return this.jdbcClient.sql("""
				DELETE FROM organization_m2m_access
				WHERE realm_id = :realmId
				  AND organization_id = :orgId
				  AND registered_client_id = :clientId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("clientId", registeredClientId)
				.update() > 0;
	}

	public boolean hasExplicitM2mAccess(UUID realmId, UUID orgId, UUID registeredClientId) {
		return this.jdbcClient.sql("""
				SELECT 1
				FROM organization_m2m_access
				WHERE realm_id = :realmId
				  AND organization_id = :orgId
				  AND registered_client_id = :clientId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("clientId", registeredClientId)
				.query(Integer.class)
				.optional()
				.isPresent();
	}

	public Set<UUID> findGrantedM2mClientIds(UUID realmId, UUID orgId) {
		List<UUID> ids = this.jdbcClient.sql("""
				SELECT registered_client_id
				FROM organization_m2m_access
				WHERE realm_id = :realmId AND organization_id = :orgId
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.query(UUID.class)
				.list();
		return new LinkedHashSet<>(ids);
	}

	// --- Realm-wide batch export queries (zero N+1) ---

	public Map<UUID, Map<String, String>> findAllMetadataByRealm(UUID realmId) {
		Map<UUID, Map<String, String>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT organization_id, meta_key, meta_value
				FROM organization_metadata
				WHERE realm_id = :realmId
				ORDER BY organization_id ASC, meta_key ASC
				""")
				.param("realmId", realmId)
				.query(rs -> {
					UUID orgId = rs.getObject("organization_id", UUID.class);
					result.computeIfAbsent(orgId, ignored -> new LinkedHashMap<>())
							.put(rs.getString("meta_key"), rs.getString("meta_value"));
				});
		return result;
	}

	public Map<UUID, List<OrganizationRole>> findAllRolesByRealm(UUID realmId) {
		Map<UUID, List<OrganizationRole>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, name, description, created_at, updated_at
				FROM organization_roles
				WHERE realm_id = :realmId
				ORDER BY organization_id ASC, name ASC, id ASC
				""")
				.param("realmId", realmId)
				.query(rs -> {
					OrganizationRole role = mapRoleRow(rs);
					result.computeIfAbsent(role.organizationId(), ignored -> new ArrayList<>()).add(role);
				});
		return result;
	}

	public Map<UUID, List<OrganizationLinkedGroupNameRow>> findAllLinkedGroupNamesByRealm(UUID realmId) {
		Map<UUID, List<OrganizationLinkedGroupNameRow>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT og.organization_id, og.group_id, g.name AS group_name
				FROM organization_groups og
				INNER JOIN groups g ON g.id = og.group_id AND g.realm_id = og.realm_id
				WHERE og.realm_id = :realmId
				ORDER BY og.organization_id ASC, g.name ASC, og.group_id ASC
				""")
				.param("realmId", realmId)
				.query(rs -> {
					UUID orgId = rs.getObject("organization_id", UUID.class);
					UUID groupId = rs.getObject("group_id", UUID.class);
					String groupName = rs.getString("group_name");
					result.computeIfAbsent(orgId, ignored -> new ArrayList<>())
							.add(new OrganizationLinkedGroupNameRow(orgId, groupId, groupName));
				});
		return result;
	}

	public Map<OrganizationGroupKey, List<String>> findAllLinkedGroupRoleNamesByRealm(UUID realmId) {
		Map<OrganizationGroupKey, List<String>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT ogr.organization_id, ogr.group_id, r.name AS role_name
				FROM organization_group_roles ogr
				INNER JOIN organization_roles r
				        ON r.id = ogr.role_id AND r.organization_id = ogr.organization_id AND r.realm_id = ogr.realm_id
				WHERE ogr.realm_id = :realmId
				ORDER BY ogr.organization_id ASC, ogr.group_id ASC, r.name ASC
				""")
				.param("realmId", realmId)
				.query(rs -> {
					OrganizationGroupKey key = new OrganizationGroupKey(
							rs.getObject("organization_id", UUID.class),
							rs.getObject("group_id", UUID.class)
					);
					result.computeIfAbsent(key, ignored -> new ArrayList<>()).add(rs.getString("role_name"));
				});
		return result;
	}

	public Map<UUID, List<OrganizationConnection>> findAllConnectionsByRealm(UUID realmId) {
		Map<UUID, List<OrganizationConnection>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, connection_type, idp_id, enabled, created_at, updated_at
				FROM organization_connections
				WHERE realm_id = :realmId
				ORDER BY organization_id ASC, connection_type ASC, id ASC
				""")
				.param("realmId", realmId)
				.query(rs -> {
					OrganizationConnection conn = mapConnectionRow(rs, 0);
					result.computeIfAbsent(conn.organizationId(), ignored -> new ArrayList<>()).add(conn);
				});
		return result;
	}

	public Map<UUID, Set<UUID>> findAllLinkedApplicationIdsByRealm(UUID realmId) {
		Map<UUID, Set<UUID>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT organization_id, registered_client_id
				FROM organization_applications
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(rs -> {
					UUID orgId = rs.getObject("organization_id", UUID.class);
					UUID clientId = rs.getObject("registered_client_id", UUID.class);
					result.computeIfAbsent(orgId, ignored -> new LinkedHashSet<>()).add(clientId);
				});
		return result;
	}

	public Map<UUID, Set<UUID>> findAllGrantedM2mClientIdsByRealm(UUID realmId) {
		Map<UUID, Set<UUID>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT organization_id, registered_client_id
				FROM organization_m2m_access
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(rs -> {
					UUID orgId = rs.getObject("organization_id", UUID.class);
					UUID clientId = rs.getObject("registered_client_id", UUID.class);
					result.computeIfAbsent(orgId, ignored -> new LinkedHashSet<>()).add(clientId);
				});
		return result;
	}

	public Map<UUID, List<OrganizationDomain>> findAllDomainsByRealm(UUID realmId) {
		Map<UUID, List<OrganizationDomain>> result = new LinkedHashMap<>();
		this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, domain, verification_token, status,
				       discovery_enabled, last_checked_at, verified_at, created_at, updated_at
				FROM organization_domains
				WHERE realm_id = :realmId
				ORDER BY organization_id ASC, domain ASC
				""")
				.param("realmId", realmId)
				.query(rs -> {
					Timestamp lastCheckedAt = rs.getTimestamp("last_checked_at");
					Timestamp verifiedAt = rs.getTimestamp("verified_at");
					OrganizationDomain domain = new OrganizationDomain(
							rs.getObject("id", UUID.class),
							rs.getObject("realm_id", UUID.class),
							rs.getObject("organization_id", UUID.class),
							rs.getString("domain"),
							rs.getString("verification_token"),
							OrganizationDomainStatus.parse(rs.getString("status")),
							rs.getBoolean("discovery_enabled"),
							lastCheckedAt != null ? lastCheckedAt.toInstant() : null,
							verifiedAt != null ? verifiedAt.toInstant() : null,
							rs.getTimestamp("created_at").toInstant(),
							rs.getTimestamp("updated_at").toInstant()
					);
					result.computeIfAbsent(domain.organizationId(), ignored -> new ArrayList<>()).add(domain);
				});
		return result;
	}

	public record OrganizationLinkedGroupNameRow(UUID organizationId, UUID groupId, String groupName) {
	}

	public record OrganizationGroupKey(UUID organizationId, UUID groupId) {
	}

	// --- Row mappers & helper records ---

	private OrganizationSummary mapSummaryRow(ResultSet rs, int rowNum) throws SQLException {
		return new OrganizationSummary(
				rs.getObject("id", UUID.class),
				rs.getString("public_id"),
				rs.getObject("realm_id", UUID.class),
				rs.getString("name"),
				rs.getString("display_name"),
				rs.getString("logo_url"),
				rs.getString("primary_color"),
				rs.getString("page_background_color"),
				ThirdPartyAccessPolicy.parse(rs.getString("third_party_access_policy")),
				rs.getBoolean("per_app_access_enabled"),
				rs.getLong("member_count"),
				rs.getLong("group_count"),
				rs.getLong("role_count"),
				rs.getLong("domain_count"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

	private OrganizationRole mapRoleRow(ResultSet rs) throws SQLException {
		return new OrganizationRole(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("organization_id", UUID.class),
				rs.getString("name"),
				rs.getString("description"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

	private OrganizationConnection mapConnectionRow(ResultSet rs, int rowNum) throws SQLException {
		return new OrganizationConnection(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("organization_id", UUID.class),
				ClientConnectionType.valueOf(rs.getString("connection_type")),
				rs.getObject("idp_id", UUID.class),
				rs.getBoolean("enabled"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

	private Group mapGroupRow(ResultSet rs) throws SQLException {
		return new Group(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("name"),
				rs.getString("description"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

	private User mapUserRow(ResultSet rs) throws SQLException {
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

	private static PrefixRange toPrefixRange(String searchQuery) {
		if (searchQuery == null || searchQuery.isBlank()) {
			return null;
		}
		String lower = searchQuery.trim().toLowerCase(Locale.ROOT);
		int[] codePoints = lower.codePoints().toArray();
		for (int i = codePoints.length - 1; i >= 0; i--) {
			int cp = codePoints[i];
			if (cp < Character.MAX_CODE_POINT) {
				// Skip UTF-16 surrogate code points (U+D800..U+DFFF) so upperBound remains valid UTF-8.
				int next = (cp == 0xD7FF) ? 0xE000 : cp + 1;
				StringBuilder sb = new StringBuilder(lower.length());
				for (int j = 0; j < i; j++) {
					sb.appendCodePoint(codePoints[j]);
				}
				sb.appendCodePoint(next);
				return new PrefixRange(lower, sb.toString());
			}
		}
		return new PrefixRange(lower, null);
	}

	private record PrefixRange(String lowerBound, String upperBound) {
	}

	public record OrganizationMemberRow(User user, Instant joinedAt) {
	}

	public record OrganizationGroupRow(Group group, Instant linkedAt, long memberCount) {
	}

}
