package com.yigitucun.warden.session.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.session.domain.UserSession;
import org.springframework.data.repository.CrudRepository;

public interface UserSessionRepository extends CrudRepository<UserSession, UUID> {

	Optional<UserSession> findBySessionId(String sessionId);

	Optional<UserSession> findByRealmIdAndId(UUID realmId, UUID id);

	List<UserSession> findAllByRealmIdAndRevokedAtIsNullOrderByCreatedAtDesc(UUID realmId);

	List<UserSession> findAllByRealmIdAndUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(UUID realmId, UUID userId);

}
