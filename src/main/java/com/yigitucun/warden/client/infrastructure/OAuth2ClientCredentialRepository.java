package com.yigitucun.warden.client.infrastructure;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.client.domain.OAuth2ClientCredential;
import com.yigitucun.warden.client.domain.OAuth2ClientCredentialType;
import org.springframework.data.repository.CrudRepository;

public interface OAuth2ClientCredentialRepository extends CrudRepository<OAuth2ClientCredential, UUID> {

	List<OAuth2ClientCredential> findAllByRealmIdAndRegisteredClientIdOrderByCreatedAtDesc(
			UUID realmId,
			UUID registeredClientId
	);

	List<OAuth2ClientCredential> findAllByRealmIdAndRegisteredClientIdAndCredentialTypeOrderByCreatedAtDesc(
			UUID realmId,
			UUID registeredClientId,
			OAuth2ClientCredentialType credentialType
	);

	Optional<OAuth2ClientCredential> findByRealmIdAndRegisteredClientIdAndId(
			UUID realmId,
			UUID registeredClientId,
			UUID id
	);

	void deleteAllByRealmIdAndRegisteredClientId(UUID realmId, UUID registeredClientId);

}
