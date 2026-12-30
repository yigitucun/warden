package com.yigitucun.warden.delegatedadmin.infrastructure;

import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.delegatedadmin.domain.DelegatedRealmAdmin;
import org.springframework.data.repository.CrudRepository;

public interface DelegatedRealmAdminRepository extends CrudRepository<DelegatedRealmAdmin, UUID> {

	Optional<DelegatedRealmAdmin> findByUserIdAndTargetRealmId(UUID userId, UUID targetRealmId);

	boolean existsByUserIdAndTargetRealmId(UUID userId, UUID targetRealmId);

	void deleteByTargetRealmIdAndId(UUID targetRealmId, UUID id);

}
