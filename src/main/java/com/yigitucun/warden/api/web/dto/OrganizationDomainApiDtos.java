package com.yigitucun.warden.api.web.dto;

import java.time.Instant;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationDomainStatus;

public final class OrganizationDomainApiDtos {

	private OrganizationDomainApiDtos() {
	}

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record OrganizationDomainResponse(
			UUID id,
			UUID realmId,
			UUID organizationId,
			String domain,
			String txtRecordName,
			String txtRecordValue,
			OrganizationDomainStatus status,
			boolean discoveryEnabled,
			Instant lastCheckedAt,
			Instant verifiedAt,
			Instant createdAt,
			Instant updatedAt
	) {

		public static OrganizationDomainResponse from(OrganizationDomain domain) {
			return new OrganizationDomainResponse(
					domain.id(),
					domain.realmId(),
					domain.organizationId(),
					domain.domain(),
					domain.txtRecordName(),
					domain.txtRecordValue(),
					domain.status(),
					domain.discoveryEnabled(),
					domain.lastCheckedAt(),
					domain.verifiedAt(),
					domain.createdAt(),
					domain.updatedAt()
			);
		}

	}

	public record CreateOrganizationDomainRequest(
			String domain
	) {
	}

	public record UpdateOrganizationDomainRequest(
			Boolean discoveryEnabled
	) {
	}

}
