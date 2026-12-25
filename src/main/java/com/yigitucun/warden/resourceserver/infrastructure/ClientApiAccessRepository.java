package com.yigitucun.warden.resourceserver.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.resourceserver.domain.ApiAccessChannel;
import com.yigitucun.warden.resourceserver.domain.ClientApiAccess;
import org.springframework.data.repository.CrudRepository;

public interface ClientApiAccessRepository extends CrudRepository<ClientApiAccess, UUID> {

	List<ClientApiAccess> findAllByRealmIdAndRegisteredClientId(UUID realmId, UUID registeredClientId);

	List<ClientApiAccess> findAllByRealmId(UUID realmId);

	Optional<ClientApiAccess> findByRealmIdAndRegisteredClientIdAndResourceServerIdAndAccessChannel(
			UUID realmId,
			UUID registeredClientId,
			UUID resourceServerId,
			ApiAccessChannel accessChannel
	);

}
