package com.yigitucun.warden.client.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.OAuth2ClientConnection;
import org.springframework.data.repository.CrudRepository;

public interface OAuth2ClientConnectionRepository extends CrudRepository<OAuth2ClientConnection, UUID> {

	List<OAuth2ClientConnection> findAllByRealmIdAndRegisteredClientId(UUID realmId, UUID registeredClientId);

	List<OAuth2ClientConnection> findAllByRealmId(UUID realmId);

	Optional<OAuth2ClientConnection> findByRealmIdAndRegisteredClientIdAndConnectionTypeAndIdpIdIsNull(
			UUID realmId,
			UUID registeredClientId,
			ClientConnectionType connectionType
	);

	Optional<OAuth2ClientConnection> findByRealmIdAndRegisteredClientIdAndIdpId(
			UUID realmId,
			UUID registeredClientId,
			UUID idpId
	);

}
