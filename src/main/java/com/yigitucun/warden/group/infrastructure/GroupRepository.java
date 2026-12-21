package com.yigitucun.warden.group.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.group.domain.Group;
import org.springframework.data.repository.CrudRepository;

public interface GroupRepository extends CrudRepository<Group, UUID> {

	Optional<Group> findByRealmIdAndId(UUID realmId, UUID id);

	Optional<Group> findByRealmIdAndName(UUID realmId, String name);

	boolean existsByRealmIdAndName(UUID realmId, String name);

	List<Group> findAllByRealmIdOrderByNameAsc(UUID realmId);

	void deleteByRealmIdAndId(UUID realmId, UUID id);

}
