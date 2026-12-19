package com.yigitucun.warden.role.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.role.domain.Role;
import org.springframework.data.repository.CrudRepository;

public interface RoleRepository extends CrudRepository<Role, UUID> {

	Optional<Role> findByRealmIdAndId(UUID realmId, UUID id);

	Optional<Role> findByRealmIdAndName(UUID realmId, String name);

	boolean existsByRealmIdAndName(UUID realmId, String name);

	List<Role> findAllByRealmIdOrderByNameAsc(UUID realmId);

	void deleteByRealmIdAndId(UUID realmId, UUID id);

}
