package com.yigitucun.warden.credential.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.credential.domain.Credential;
import com.yigitucun.warden.credential.domain.CredentialType;
import org.springframework.data.repository.CrudRepository;

public interface CredentialRepository extends CrudRepository<Credential, UUID> {

	Optional<Credential> findByRealmIdAndUserIdAndType(UUID realmId, UUID userId, CredentialType type);

	List<Credential> findAllByRealmIdAndUserId(UUID realmId, UUID userId);

	boolean existsByRealmIdAndUserIdAndType(UUID realmId, UUID userId, CredentialType type);

	void deleteByRealmIdAndUserIdAndType(UUID realmId, UUID userId, CredentialType type);

	void deleteAllByRealmIdAndUserId(UUID realmId, UUID userId);

}
