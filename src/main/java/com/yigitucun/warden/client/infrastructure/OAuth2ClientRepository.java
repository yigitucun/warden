package com.yigitucun.warden.client.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.domain.OAuth2Client;
import org.springframework.data.repository.CrudRepository;

public interface OAuth2ClientRepository extends CrudRepository<OAuth2Client, UUID> {

	Optional<OAuth2Client> findByRealmIdAndId(UUID realmId, UUID id);

	Optional<OAuth2Client> findByRealmIdAndClientId(UUID realmId, String clientId);

	boolean existsByRealmIdAndClientId(UUID realmId, String clientId);

	List<OAuth2Client> findAllByRealmIdOrderByClientIdAsc(UUID realmId);

	long countByRealmId(UUID realmId);

	void deleteByRealmIdAndId(UUID realmId, UUID id);

}
