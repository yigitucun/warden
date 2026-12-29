package com.yigitucun.warden.permission.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.permission.domain.Permission;
import org.springframework.data.repository.CrudRepository;

public interface PermissionRepository extends CrudRepository<Permission, UUID> {

	Optional<Permission> findByRealmIdAndId(UUID realmId, UUID id);

	Optional<Permission> findByRealmIdAndName(UUID realmId, String name);

	boolean existsByRealmIdAndName(UUID realmId, String name);

	List<Permission> findAllByRealmIdOrderByNameAsc(UUID realmId);

	void deleteByRealmIdAndId(UUID realmId, UUID id);

}
