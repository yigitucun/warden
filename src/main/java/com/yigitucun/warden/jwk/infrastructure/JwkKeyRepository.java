package com.yigitucun.warden.jwk.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.jwk.domain.JwkKey;
import org.springframework.data.repository.CrudRepository;

public interface JwkKeyRepository extends CrudRepository<JwkKey, UUID> {

	Optional<JwkKey> findByRealmIdAndId(UUID realmId, UUID id);

	Optional<JwkKey> findByRealmIdAndKid(UUID realmId, String kid);

	Optional<JwkKey> findFirstByRealmIdAndActiveTrueOrderByCreatedAtDesc(UUID realmId);

	List<JwkKey> findAllByRealmIdAndActiveTrue(UUID realmId);

	List<JwkKey> findAllByRealmIdOrderByCreatedAtDesc(UUID realmId);

}
