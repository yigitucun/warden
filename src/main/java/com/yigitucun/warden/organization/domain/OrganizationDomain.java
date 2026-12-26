package com.yigitucun.warden.organization.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("organization_domains")
public record OrganizationDomain(
		@Id UUID id,
		UUID realmId,
		UUID organizationId,
		String domain,
		String verificationToken,
		OrganizationDomainStatus status,
		boolean discoveryEnabled,
		Instant lastCheckedAt,
		Instant verifiedAt,
		Instant createdAt,
		Instant updatedAt
) {

	public static final String TXT_RECORD_PREFIX = "_warden-verify.";
	public static final String TOKEN_PREFIX = "warden-site-verification=";

	@PersistenceCreator
	public OrganizationDomain {
		status = status == null ? OrganizationDomainStatus.PENDING : status;
	}

	public static OrganizationDomain create(
			UUID realmId,
			UUID organizationId,
			String domain,
			String verificationToken,
			Instant now
	) {
		return new OrganizationDomain(
				null,
				realmId,
				organizationId,
				domain,
				verificationToken,
				OrganizationDomainStatus.PENDING,
				false,
				null,
				null,
				now,
				now
		);
	}

	public String txtRecordName() {
		return TXT_RECORD_PREFIX + this.domain;
	}

	public String txtRecordValue() {
		return this.verificationToken;
	}

	public boolean isVerified() {
		return this.status == OrganizationDomainStatus.VERIFIED;
	}

	@Override
	public String toString() {
		return "OrganizationDomain[id=" + id
				+ ", realmId=" + realmId
				+ ", organizationId=" + organizationId
				+ ", domain=" + domain
				+ ", verificationToken=[REDACTED]"
				+ ", status=" + status
				+ ", discoveryEnabled=" + discoveryEnabled
				+ ", lastCheckedAt=" + lastCheckedAt
				+ ", verifiedAt=" + verifiedAt
				+ ", createdAt=" + createdAt
				+ ", updatedAt=" + updatedAt
				+ "]";
	}

}
