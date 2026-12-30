package com.yigitucun.warden.organization.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationDomainStatus;
import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class OrganizationDomainRepository {

	private final JdbcClient jdbcClient;

	public OrganizationDomainRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public OrganizationDomain insert(OrganizationDomain domain) {
		UUID id = domain.id() != null ? domain.id() : UUID.randomUUID();
		this.jdbcClient.sql("""
				INSERT INTO organization_domains (
				    id, realm_id, organization_id, domain, verification_token, status,
				    discovery_enabled, last_checked_at, verified_at, created_at, updated_at
				)
				VALUES (
				    :id, :realmId, :organizationId, :domain, :verificationToken, :status,
				    :discoveryEnabled, :lastCheckedAt, :verifiedAt, :createdAt, :updatedAt
				)
				""")
				.param("id", id)
				.param("realmId", domain.realmId())
				.param("organizationId", domain.organizationId())
				.param("domain", domain.domain())
				.param("verificationToken", domain.verificationToken())
				.param("status", domain.status().name())
				.param("discoveryEnabled", domain.discoveryEnabled())
				.param("lastCheckedAt", toTimestamp(domain.lastCheckedAt()))
				.param("verifiedAt", toTimestamp(domain.verifiedAt()))
				.param("createdAt", Timestamp.from(domain.createdAt()))
				.param("updatedAt", Timestamp.from(domain.updatedAt()))
				.update();

		return new OrganizationDomain(
				id,
				domain.realmId(),
				domain.organizationId(),
				domain.domain(),
				domain.verificationToken(),
				domain.status(),
				domain.discoveryEnabled(),
				domain.lastCheckedAt(),
				domain.verifiedAt(),
				domain.createdAt(),
				domain.updatedAt()
		);
	}

	public Optional<OrganizationDomain> findById(UUID realmId, UUID organizationId, UUID domainId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, domain, verification_token, status,
				       discovery_enabled, last_checked_at, verified_at, created_at, updated_at
				FROM organization_domains
				WHERE realm_id = :realmId
				  AND organization_id = :organizationId
				  AND id = :domainId
				""")
				.param("realmId", realmId)
				.param("organizationId", organizationId)
				.param("domainId", domainId)
				.query(this::mapDomain)
				.optional();
	}

	public List<OrganizationDomain> findAllByOrganization(UUID realmId, UUID organizationId) {
		return this.jdbcClient.sql("""
				SELECT id, realm_id, organization_id, domain, verification_token, status,
				       discovery_enabled, last_checked_at, verified_at, created_at, updated_at
				FROM organization_domains
				WHERE realm_id = :realmId
				  AND organization_id = :organizationId
				ORDER BY created_at ASC, domain ASC
				""")
				.param("realmId", realmId)
				.param("organizationId", organizationId)
				.query(this::mapDomain)
				.list();
	}

	public boolean existsByOrganizationAndDomain(UUID realmId, UUID organizationId, String domain) {
		Integer count = this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM organization_domains
				WHERE realm_id = :realmId
				  AND organization_id = :organizationId
				  AND domain = :domain
				""")
				.param("realmId", realmId)
				.param("organizationId", organizationId)
				.param("domain", domain)
				.query(Integer.class)
				.single();
		return count != null && count > 0;
	}

	public int updateVerificationResult(
			UUID realmId,
			UUID organizationId,
			UUID domainId,
			OrganizationDomainStatus status,
			boolean discoveryEnabled,
			Instant lastCheckedAt,
			Instant verifiedAt,
			Instant updatedAt
	) {
		return this.jdbcClient.sql("""
				UPDATE organization_domains
				SET status = :status,
				    discovery_enabled = :discoveryEnabled,
				    last_checked_at = :lastCheckedAt,
				    verified_at = :verifiedAt,
				    updated_at = :updatedAt
				WHERE realm_id = :realmId
				  AND organization_id = :organizationId
				  AND id = :domainId
				""")
				.param("status", status.name())
				.param("discoveryEnabled", discoveryEnabled)
				.param("lastCheckedAt", Timestamp.from(lastCheckedAt))
				.param("verifiedAt", toTimestamp(verifiedAt))
				.param("updatedAt", Timestamp.from(updatedAt))
				.param("realmId", realmId)
				.param("organizationId", organizationId)
				.param("domainId", domainId)
				.update();
	}

	public int updateDiscoveryEnabled(
			UUID realmId,
			UUID organizationId,
			UUID domainId,
			boolean discoveryEnabled,
			Instant updatedAt
	) {
		return this.jdbcClient.sql("""
				UPDATE organization_domains
				SET discovery_enabled = :discoveryEnabled,
				    updated_at = :updatedAt
				WHERE realm_id = :realmId
				  AND organization_id = :organizationId
				  AND id = :domainId
				""")
				.param("discoveryEnabled", discoveryEnabled)
				.param("updatedAt", Timestamp.from(updatedAt))
				.param("realmId", realmId)
				.param("organizationId", organizationId)
				.param("domainId", domainId)
				.update();
	}

	public int delete(UUID realmId, UUID organizationId, UUID domainId) {
		return this.jdbcClient.sql("""
				DELETE FROM organization_domains
				WHERE realm_id = :realmId
				  AND organization_id = :organizationId
				  AND id = :domainId
				""")
				.param("realmId", realmId)
				.param("organizationId", organizationId)
				.param("domainId", domainId)
				.update();
	}

	public Optional<Organization> findVerifiedDiscoveryOrganization(UUID realmId, String domain) {
		return this.jdbcClient.sql("""
				SELECT o.id, o.public_id, o.realm_id, o.name, o.display_name, o.logo_url,
				       o.primary_color, o.page_background_color, o.third_party_access_policy,
				       o.per_app_access_enabled, o.created_at, o.updated_at
				FROM organization_domains d
				JOIN organizations o
				  ON o.realm_id = d.realm_id
				 AND o.id = d.organization_id
				WHERE d.realm_id = :realmId
				  AND LOWER(d.domain) = :domain
				  AND d.status = 'VERIFIED'
				  AND d.discovery_enabled = TRUE
				""")
				.param("realmId", realmId)
				.param("domain", domain)
				.query(this::mapOrganization)
				.optional();
	}

	private OrganizationDomain mapDomain(ResultSet rs, int rowNum) throws SQLException {
		Timestamp lastCheckedAt = rs.getTimestamp("last_checked_at");
		Timestamp verifiedAt = rs.getTimestamp("verified_at");
		return new OrganizationDomain(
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
	}

	private Organization mapOrganization(ResultSet rs, int rowNum) throws SQLException {
		return new Organization(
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
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

	private static Timestamp toTimestamp(Instant instant) {
		return instant != null ? Timestamp.from(instant) : null;
	}

}
