package com.yigitucun.warden.email.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RealmSmtpSettingsRepository {

	private final JdbcClient jdbcClient;

	public RealmSmtpSettingsRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<RealmSmtpSettings> findByRealmId(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT realm_id, enabled, provider_type, provider_region, provider_domain, api_key_encrypted,
				       host, port, username, encrypted_password,
				       from_address, from_name, starttls_enabled, ssl_enabled, updated_at
				FROM realm_smtp_settings
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(RealmSmtpSettingsRepository::mapRow)
				.optional();
	}

	public RealmSmtpSettings save(RealmSmtpSettings settings) {
		this.jdbcClient.sql("""
				INSERT INTO realm_smtp_settings (
				    realm_id, enabled, provider_type, provider_region, provider_domain, api_key_encrypted,
				    host, port, username, encrypted_password,
				    from_address, from_name, starttls_enabled, ssl_enabled, updated_at
				)
				VALUES (
				    :realmId, :enabled, :providerType, :providerRegion, :providerDomain, :apiKeyEncrypted,
				    :host, :port, :username, :encryptedPassword,
				    :fromAddress, :fromName, :starttlsEnabled, :sslEnabled, :updatedAt
				)
				ON CONFLICT (realm_id) DO UPDATE SET
				    enabled = EXCLUDED.enabled,
				    provider_type = EXCLUDED.provider_type,
				    provider_region = EXCLUDED.provider_region,
				    provider_domain = EXCLUDED.provider_domain,
				    api_key_encrypted = EXCLUDED.api_key_encrypted,
				    host = EXCLUDED.host,
				    port = EXCLUDED.port,
				    username = EXCLUDED.username,
				    encrypted_password = EXCLUDED.encrypted_password,
				    from_address = EXCLUDED.from_address,
				    from_name = EXCLUDED.from_name,
				    starttls_enabled = EXCLUDED.starttls_enabled,
				    ssl_enabled = EXCLUDED.ssl_enabled,
				    updated_at = EXCLUDED.updated_at
				""")
				.param("realmId", settings.realmId())
				.param("enabled", settings.enabled())
				.param("providerType", settings.providerType().name())
				.param("providerRegion", settings.providerRegion())
				.param("providerDomain", settings.providerDomain())
				.param("apiKeyEncrypted", settings.apiKeyEncrypted())
				.param("host", settings.host())
				.param("port", settings.port())
				.param("username", settings.username())
				.param("encryptedPassword", settings.encryptedPassword())
				.param("fromAddress", settings.fromAddress())
				.param("fromName", settings.fromName())
				.param("starttlsEnabled", settings.starttlsEnabled())
				.param("sslEnabled", settings.sslEnabled())
				.param("updatedAt", Timestamp.from(settings.updatedAt()))
				.update();
		return settings;
	}

	private static RealmSmtpSettings mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp updatedAt = rs.getTimestamp("updated_at");
		return new RealmSmtpSettings(
				rs.getObject("realm_id", UUID.class),
				rs.getBoolean("enabled"),
				EmailProviderType.parse(rs.getString("provider_type")),
				rs.getString("provider_region"),
				rs.getString("provider_domain"),
				rs.getString("api_key_encrypted"),
				rs.getString("host"),
				rs.getInt("port"),
				rs.getString("username"),
				rs.getString("encrypted_password"),
				rs.getString("from_address"),
				rs.getString("from_name"),
				rs.getBoolean("starttls_enabled"),
				rs.getBoolean("ssl_enabled"),
				updatedAt != null ? updatedAt.toInstant() : Instant.EPOCH
		);
	}

}
