package com.yigitucun.warden.resourceserver.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import org.springframework.data.repository.CrudRepository;

public interface ResourceServerRepository extends CrudRepository<ResourceServer, UUID> {

	Optional<ResourceServer> findByRealmIdAndId(UUID realmId, UUID id);

	Optional<ResourceServer> findByRealmIdAndIdentifier(UUID realmId, String identifier);

	List<ResourceServer> findAllByRealmIdOrderByNameAsc(UUID realmId);

	boolean existsByRealmIdAndIdentifier(UUID realmId, String identifier);

}
