package com.yigitucun.warden.oauth2.application;

import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class OAuth2AuthorizationCleanupService {

	private final JdbcClient jdbcClient;

	public OAuth2AuthorizationCleanupService(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	@Transactional
	public int revokeAllForUser(UUID realmId, String principalName) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (principalName == null || principalName.isBlank()) {
			return 0;
		}
		this.jdbcClient.sql("""
				UPDATE oauth2_refresh_token_history
				SET status = 'REVOKED'
				WHERE realm_id = :realmId
				  AND principal_name = :principalName
				  AND status <> 'REVOKED'
				""")
				.param("realmId", realmId)
				.param("principalName", principalName)
				.update();
		return this.jdbcClient.sql("""
				DELETE FROM oauth2_authorizations
				WHERE realm_id = :realmId AND principal_name = :principalName
				""")
				.param("realmId", realmId)
				.param("principalName", principalName)
				.update();
	}

}
