package com.yigitucun.warden.organization.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.organization.domain.Organization;
import org.springframework.data.repository.CrudRepository;

public interface OrganizationRepository extends CrudRepository<Organization, UUID> {

	Optional<Organization> findByRealmIdAndId(UUID realmId, UUID id);

	Optional<Organization> findByRealmIdAndPublicId(UUID realmId, String publicId);

	Optional<Organization> findByRealmIdAndName(UUID realmId, String name);

	boolean existsByPublicId(String publicId);

	boolean existsByRealmIdAndName(UUID realmId, String name);

	List<Organization> findAllByRealmIdOrderByDisplayNameAscNameAsc(UUID realmId);

	long countByRealmId(UUID realmId);

	void deleteByRealmIdAndId(UUID realmId, UUID id);

}
