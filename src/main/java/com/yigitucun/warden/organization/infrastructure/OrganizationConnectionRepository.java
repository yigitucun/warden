package com.yigitucun.warden.organization.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.organization.domain.OrganizationConnection;
import org.springframework.data.repository.CrudRepository;

public interface OrganizationConnectionRepository extends CrudRepository<OrganizationConnection, UUID> {

	List<OrganizationConnection> findAllByRealmIdAndOrganizationId(UUID realmId, UUID organizationId);

	List<OrganizationConnection> findAllByRealmIdAndOrganizationIdAndEnabledTrue(UUID realmId, UUID organizationId);

	Optional<OrganizationConnection> findByRealmIdAndOrganizationIdAndId(UUID realmId, UUID organizationId, UUID id);

	void deleteByRealmIdAndOrganizationIdAndId(UUID realmId, UUID organizationId, UUID id);

}
