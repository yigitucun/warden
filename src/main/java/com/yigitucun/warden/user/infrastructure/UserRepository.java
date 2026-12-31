package com.yigitucun.warden.user.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.user.domain.User;
import org.springframework.data.repository.CrudRepository;

public interface UserRepository extends CrudRepository<User, UUID> {

	Optional<User> findByRealmIdAndId(UUID realmId, UUID id);

	Optional<User> findByRealmIdAndUsername(UUID realmId, String username);

	Optional<User> findByRealmIdAndEmail(UUID realmId, String email);

	Optional<User> findByRealmIdAndScimExternalId(UUID realmId, String scimExternalId);

	boolean existsByRealmIdAndUsername(UUID realmId, String username);

	boolean existsByRealmIdAndEmail(UUID realmId, String email);

	boolean existsByRealmIdAndScimExternalId(UUID realmId, String scimExternalId);

	List<User> findAllByRealmIdOrderByUsernameAsc(UUID realmId);

	void deleteByRealmIdAndId(UUID realmId, UUID id);

}
