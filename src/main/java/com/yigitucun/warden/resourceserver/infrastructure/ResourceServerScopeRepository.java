package com.yigitucun.warden.resourceserver.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.resourceserver.domain.ResourceServerScope;
import org.springframework.data.repository.CrudRepository;

public interface ResourceServerScopeRepository extends CrudRepository<ResourceServerScope, UUID> {

	List<ResourceServerScope> findAllByRealmIdAndResourceServerIdOrderByNameAsc(UUID realmId, UUID resourceServerId);

	List<ResourceServerScope> findAllByRealmIdOrderByNameAsc(UUID realmId);

	Optional<ResourceServerScope> findByRealmIdAndResourceServerIdAndId(UUID realmId, UUID resourceServerId, UUID id);

	Optional<ResourceServerScope> findByRealmIdAndResourceServerIdAndName(
			UUID realmId,
			UUID resourceServerId,
			String name
	);

	boolean existsByRealmIdAndResourceServerIdAndName(UUID realmId, UUID resourceServerId, String name);

}
