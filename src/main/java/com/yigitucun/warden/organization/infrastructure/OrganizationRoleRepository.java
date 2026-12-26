package com.yigitucun.warden.organization.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.organization.domain.OrganizationRole;
import org.springframework.data.repository.CrudRepository;

public interface OrganizationRoleRepository extends CrudRepository<OrganizationRole, UUID> {

	Optional<OrganizationRole> findByRealmIdAndOrganizationIdAndId(UUID realmId, UUID organizationId, UUID id);

	Optional<OrganizationRole> findByRealmIdAndOrganizationIdAndName(UUID realmId, UUID organizationId, String name);

	boolean existsByRealmIdAndOrganizationIdAndName(UUID realmId, UUID organizationId, String name);

	List<OrganizationRole> findAllByRealmIdAndOrganizationIdOrderByNameAsc(UUID realmId, UUID organizationId);

	void deleteByRealmIdAndOrganizationIdAndId(UUID realmId, UUID organizationId, UUID id);

}
