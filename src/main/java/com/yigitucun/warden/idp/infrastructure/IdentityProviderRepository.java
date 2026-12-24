package com.yigitucun.warden.idp.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderProtocol;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class IdentityProviderRepository {

	private static final String SELECT_COLUMNS = """
			SELECT id, realm_id, provider_type, preset_key, protocol, alias, display_name, enabled,
			       client_id, encrypted_client_secret, issuer_uri, authorization_uri, token_uri,
			       user_info_uri, jwk_set_uri, scopes, user_id_attribute, email_attribute, name_attribute,
			       auto_create_users, created_at, updated_at
			FROM realm_identity_providers
			""";

	private final JdbcClient jdbcClient;

	public IdentityProviderRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<IdentityProvider> findAllByRealmId(UUID realmId) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId
				ORDER BY alias ASC
				""")
				.param("realmId", realmId)
				.query(IdentityProviderRepository::mapRow)
				.list();
	}

	public long countByRealmId(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM realm_identity_providers
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
	}

	public List<IdentityProvider> findEnabledByRealmId(UUID realmId) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId AND enabled = TRUE
				ORDER BY alias ASC
				""")
				.param("realmId", realmId)
				.query(IdentityProviderRepository::mapRow)
				.list();
	}

	public Optional<IdentityProvider> findByRealmIdAndId(UUID realmId, UUID id) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.query(IdentityProviderRepository::mapRow)
				.optional();
	}

	public Optional<IdentityProvider> findByRealmIdAndAlias(UUID realmId, String alias) {
		return this.jdbcClient.sql(SELECT_COLUMNS + """
				WHERE realm_id = :realmId AND alias = :alias
				""")
				.param("realmId", realmId)
				.param("alias", alias)
				.query(IdentityProviderRepository::mapRow)
				.optional();
	}

	public IdentityProvider insert(IdentityProvider provider) {
		this.jdbcClient.sql("""
				INSERT INTO realm_identity_providers (
				    id, realm_id, provider_type, preset_key, protocol, alias, display_name, enabled,
				    client_id, encrypted_client_secret, issuer_uri, authorization_uri, token_uri,
				    user_info_uri, jwk_set_uri, scopes, user_id_attribute, email_attribute, name_attribute,
				    auto_create_users, created_at, updated_at
				)
				VALUES (
				    :id, :realmId, :providerType, :presetKey, :protocol, :alias, :displayName, :enabled,
				    :clientId, :encryptedClientSecret, :issuerUri, :authorizationUri, :tokenUri,
				    :userInfoUri, :jwkSetUri, :scopes, :userIdAttribute, :emailAttribute, :nameAttribute,
				    :autoCreateUsers, :createdAt, :updatedAt
				)
				""")
				.param("id", provider.id())
				.param("realmId", provider.realmId())
				.param("providerType", provider.providerType().name())
				.param("presetKey", provider.presetKey())
				.param("protocol", provider.protocol().name())
				.param("alias", provider.alias())
				.param("displayName", provider.displayName())
				.param("enabled", provider.enabled())
				.param("clientId", provider.clientId())
				.param("encryptedClientSecret", provider.encryptedClientSecret())
				.param("issuerUri", provider.issuerUri())
				.param("authorizationUri", provider.authorizationUri())
				.param("tokenUri", provider.tokenUri())
				.param("userInfoUri", provider.userInfoUri())
				.param("jwkSetUri", provider.jwkSetUri())
				.param("scopes", provider.scopes())
				.param("userIdAttribute", provider.userIdAttribute())
				.param("emailAttribute", provider.emailAttribute())
				.param("nameAttribute", provider.nameAttribute())
				.param("autoCreateUsers", provider.autoCreateUsers())
				.param("createdAt", Timestamp.from(provider.createdAt()))
				.param("updatedAt", Timestamp.from(provider.updatedAt()))
				.update();
		return provider;
	}

	public IdentityProvider update(IdentityProvider provider) {
		this.jdbcClient.sql("""
				UPDATE realm_identity_providers
				SET display_name = :displayName,
				    enabled = :enabled,
				    client_id = :clientId,
				    encrypted_client_secret = :encryptedClientSecret,
				    issuer_uri = :issuerUri,
				    authorization_uri = :authorizationUri,
				    token_uri = :tokenUri,
				    user_info_uri = :userInfoUri,
				    jwk_set_uri = :jwkSetUri,
				    scopes = :scopes,
				    user_id_attribute = :userIdAttribute,
				    email_attribute = :emailAttribute,
				    name_attribute = :nameAttribute,
				    auto_create_users = :autoCreateUsers,
				    updated_at = :updatedAt
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("displayName", provider.displayName())
				.param("enabled", provider.enabled())
				.param("clientId", provider.clientId())
				.param("encryptedClientSecret", provider.encryptedClientSecret())
				.param("issuerUri", provider.issuerUri())
				.param("authorizationUri", provider.authorizationUri())
				.param("tokenUri", provider.tokenUri())
				.param("userInfoUri", provider.userInfoUri())
				.param("jwkSetUri", provider.jwkSetUri())
				.param("scopes", provider.scopes())
				.param("userIdAttribute", provider.userIdAttribute())
				.param("emailAttribute", provider.emailAttribute())
				.param("nameAttribute", provider.nameAttribute())
				.param("autoCreateUsers", provider.autoCreateUsers())
				.param("updatedAt", Timestamp.from(provider.updatedAt()))
				.param("realmId", provider.realmId())
				.param("id", provider.id())
				.update();
		return provider;
	}

	public boolean deleteByRealmIdAndId(UUID realmId, UUID id) {
		int deleted = this.jdbcClient.sql("""
				DELETE FROM realm_identity_providers
				WHERE realm_id = :realmId AND id = :id
				""")
				.param("realmId", realmId)
				.param("id", id)
				.update();
		return deleted == 1;
	}

	private static IdentityProvider mapRow(ResultSet rs, int rowNum) throws SQLException {
		IdentityProviderType type = IdentityProviderType.valueOf(rs.getString("provider_type"));
		String presetKey = rs.getString("preset_key");
		String protocolRaw = rs.getString("protocol");
		IdentityProviderProtocol protocol = IdentityProviderProtocol.parse(protocolRaw, type.preset().protocol());
		return new IdentityProvider(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				type,
				presetKey != null ? presetKey : type.alias(),
				protocol,
				rs.getString("alias"),
				rs.getString("display_name"),
				rs.getBoolean("enabled"),
				rs.getString("client_id"),
				rs.getString("encrypted_client_secret"),
				rs.getString("issuer_uri"),
				rs.getString("authorization_uri"),
				rs.getString("token_uri"),
				rs.getString("user_info_uri"),
				rs.getString("jwk_set_uri"),
				rs.getString("scopes"),
				rs.getString("user_id_attribute"),
				rs.getString("email_attribute"),
				rs.getString("name_attribute"),
				rs.getBoolean("auto_create_users"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

}
