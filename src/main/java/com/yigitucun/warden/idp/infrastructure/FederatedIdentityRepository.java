package com.yigitucun.warden.idp.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.idp.domain.FederatedIdentity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class FederatedIdentityRepository {

	private static final String SELECT_COLUMNS = """
			SELECT id, realm_id, user_id, provider_id, external_user_id, external_email, created_at
			FROM user_federated_identities
			""";

	private final JdbcClient jdbcClient;

	public FederatedIdentityRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<FederatedIdentity> findByRealmIdAndProviderIdAndExternalUserId(
			UUID realmId,
			UUID providerId,
			String externalUserId
	) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId
				  AND provider_id = :providerId
				  AND external_user_id = :externalUserId
				""")
				.param("realmId", realmId)
				.param("providerId", providerId)
				.param("externalUserId", externalUserId)
				.query(FederatedIdentityRepository::mapRow)
				.optional();
	}

	public List<FederatedIdentity> findAllByRealmIdAndUserId(UUID realmId, UUID userId) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId AND user_id = :userId
				ORDER BY created_at ASC
				""")
				.param("realmId", realmId)
				.param("userId", userId)
				.query(FederatedIdentityRepository::mapRow)
				.list();
	}

	public FederatedIdentity insert(FederatedIdentity link) {
		this.jdbcClient.sql("""
				INSERT INTO user_federated_identities (
				    id, realm_id, user_id, provider_id, external_user_id, external_email, created_at
				)
				VALUES (
				    :id, :realmId, :userId, :providerId, :externalUserId, :externalEmail, :createdAt
				)
				""")
				.param("id", link.id())
				.param("realmId", link.realmId())
				.param("userId", link.userId())
				.param("providerId", link.providerId())
				.param("externalUserId", link.externalUserId())
				.param("externalEmail", link.externalEmail())
				.param("createdAt", Timestamp.from(link.createdAt()))
				.update();
		return link;
	}

	public boolean deleteByRealmIdAndId(UUID realmId, UUID id) {
		int deleted = this.jdbcClient.sql("""
				DELETE FROM user_federated_identities
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.update();
		return deleted == 1;
	}

	private static FederatedIdentity mapRow(ResultSet rs, int rowNum) throws SQLException {
		return new FederatedIdentity(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getObject("user_id", UUID.class),
				rs.getObject("provider_id", UUID.class),
				rs.getString("external_user_id"),
				rs.getString("external_email"),
				rs.getTimestamp("created_at").toInstant()
		);
	}

}
