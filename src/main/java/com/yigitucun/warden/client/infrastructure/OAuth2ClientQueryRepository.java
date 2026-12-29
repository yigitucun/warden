package com.yigitucun.warden.client.infrastructure;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.client.domain.OAuth2Client;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class OAuth2ClientQueryRepository {

	private final JdbcClient jdbcClient;

	public OAuth2ClientQueryRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public List<OAuth2Client> findPageByRealm(UUID realmId, String searchQuery, int limit, int offset) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT c.id, c.realm_id, c.client_id, c.client_secret_hash, c.client_name,
					       c.authentication_methods, c.grant_types, c.redirect_uris,
					       c.post_logout_redirect_uris, c.scopes, c.require_pkce, c.require_consent,
					       c.include_groups_claim, c.access_token_ttl_seconds, c.refresh_token_ttl_seconds,
					       c.enabled, c.application_type, c.first_party, c.description,
					       c.allowed_web_origins, c.application_login_uri, c.non_verifiable_callback_override,
					       c.jwk_set_url, c.token_endpoint_auth_signing_alg, c.x509_certificate_subject_dn,
					       c.ios_team_id, c.ios_bundle_id, c.android_package_name, c.android_sha256_fingerprints,
					       c.login_experience, c.allow_any_org_m2m, c.show_org_prompt,
					       c.backchannel_logout_uri, c.backchannel_logout_session_required,
					       c.claim_templates::text AS claim_templates,
					       c.created_at, c.updated_at
					FROM oauth2_clients c
					WHERE c.realm_id = :realmId
					  AND (LOWER(c.client_id) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(c.client_name, '')) LIKE :pattern ESCAPE '\\')
					ORDER BY c.client_id ASC, c.id ASC
					LIMIT :limit OFFSET :offset
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.param("limit", limit)
					.param("offset", offset)
					.query(this::mapClientRow)
					.list();
		}
		return this.jdbcClient.sql("""
				SELECT c.id, c.realm_id, c.client_id, c.client_secret_hash, c.client_name,
				       c.authentication_methods, c.grant_types, c.redirect_uris,
				       c.post_logout_redirect_uris, c.scopes, c.require_pkce, c.require_consent,
				       c.include_groups_claim, c.access_token_ttl_seconds, c.refresh_token_ttl_seconds,
				       c.enabled, c.application_type, c.first_party, c.description,
				       c.allowed_web_origins, c.application_login_uri, c.non_verifiable_callback_override,
				       c.jwk_set_url, c.token_endpoint_auth_signing_alg, c.x509_certificate_subject_dn,
				       c.ios_team_id, c.ios_bundle_id, c.android_package_name, c.android_sha256_fingerprints,
				       c.login_experience, c.allow_any_org_m2m, c.show_org_prompt,
				       c.backchannel_logout_uri, c.backchannel_logout_session_required,
				       c.claim_templates::text AS claim_templates,
				       c.created_at, c.updated_at
				FROM oauth2_clients c
				WHERE c.realm_id = :realmId
				ORDER BY c.client_id ASC, c.id ASC
				LIMIT :limit OFFSET :offset
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.param("offset", offset)
				.query(this::mapClientRow)
				.list();
	}

	public long countByRealm(UUID realmId, String searchQuery) {
		String pattern = toLikePattern(searchQuery);
		if (pattern != null) {
			return this.jdbcClient.sql("""
					SELECT COUNT(*)
					FROM oauth2_clients c
					WHERE c.realm_id = :realmId
					  AND (LOWER(c.client_id) LIKE :pattern ESCAPE '\\'
					       OR LOWER(COALESCE(c.client_name, '')) LIKE :pattern ESCAPE '\\')
					""")
					.param("realmId", realmId)
					.param("pattern", pattern)
					.query(Long.class)
					.single();
		}
		return this.jdbcClient.sql("""
				SELECT COUNT(*)
				FROM oauth2_clients c
				WHERE c.realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(Long.class)
				.single();
	}

	public List<String> findClientIdsByRealm(UUID realmId, int limit) {
		return this.jdbcClient.sql("""
				SELECT client_id
				FROM oauth2_clients
				WHERE realm_id = :realmId
				ORDER BY client_id ASC
				LIMIT :limit
				""")
				.param("realmId", realmId)
				.param("limit", limit)
				.query(String.class)
				.list();
	}

	public List<String> findAllowedWebOriginsByRealm(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT DISTINCT unnest(allowed_web_origins) AS origin
				FROM oauth2_clients
				WHERE realm_id = :realmId
				  AND enabled = TRUE
				  AND cardinality(allowed_web_origins) > 0
				""")
				.param("realmId", realmId)
				.query(String.class)
				.list();
	}

	public int updateClaimTemplates(UUID realmId, UUID clientId, String claimTemplatesJson, Instant now) {
		return this.jdbcClient.sql("""
				UPDATE oauth2_clients
				SET claim_templates = CAST(:claimTemplates AS jsonb),
				    updated_at = :now
				WHERE realm_id = :realmId
				  AND id = :clientId
				""")
				.param("claimTemplates", claimTemplatesJson)
				.param("now", Timestamp.from(now))
				.param("realmId", realmId)
				.param("clientId", clientId)
				.update();
	}

	private OAuth2Client mapClientRow(ResultSet rs, int rowNum) throws SQLException {
		return new OAuth2Client(
				rs.getObject("id", UUID.class),
				rs.getObject("realm_id", UUID.class),
				rs.getString("client_id"),
				rs.getString("client_secret_hash"),
				rs.getString("client_name"),
				toStringList(rs.getArray("authentication_methods")),
				toStringList(rs.getArray("grant_types")),
				toStringList(rs.getArray("redirect_uris")),
				toStringList(rs.getArray("post_logout_redirect_uris")),
				toStringList(rs.getArray("scopes")),
				rs.getBoolean("require_pkce"),
				rs.getBoolean("require_consent"),
				rs.getBoolean("include_groups_claim"),
				rs.getInt("access_token_ttl_seconds"),
				rs.getInt("refresh_token_ttl_seconds"),
				rs.getBoolean("enabled"),
				OAuth2ApplicationType.parse(rs.getString("application_type")),
				rs.getBoolean("first_party"),
				rs.getString("description"),
				toStringList(rs.getArray("allowed_web_origins")),
				rs.getString("application_login_uri"),
				rs.getObject("non_verifiable_callback_override", Boolean.class),
				rs.getString("jwk_set_url"),
				rs.getString("token_endpoint_auth_signing_alg"),
				rs.getString("x509_certificate_subject_dn"),
				rs.getString("ios_team_id"),
				rs.getString("ios_bundle_id"),
				rs.getString("android_package_name"),
				rs.getString("android_sha256_fingerprints"),
				ClientLoginExperience.parse(rs.getString("login_experience")),
				rs.getBoolean("allow_any_org_m2m"),
				rs.getBoolean("show_org_prompt"),
				rs.getString("backchannel_logout_uri"),
				rs.getBoolean("backchannel_logout_session_required"),
				rs.getString("claim_templates"),
				rs.getTimestamp("created_at").toInstant(),
				rs.getTimestamp("updated_at").toInstant()
		);
	}

	private static List<String> toStringList(Array sqlArray) throws SQLException {
		if (sqlArray == null) {
			return List.of();
		}
		Object raw = sqlArray.getArray();
		if (raw instanceof String[] strings) {
			return Arrays.asList(strings);
		}
		if (raw instanceof Object[] objects) {
			return Arrays.stream(objects).map(String::valueOf).toList();
		}
		return List.of();
	}

	private static String toLikePattern(String searchQuery) {
		if (searchQuery == null || searchQuery.isBlank()) {
			return null;
		}
		String escaped = searchQuery.trim().toLowerCase(Locale.ROOT)
				.replace("\\", "\\\\")
				.replace("%", "\\%")
				.replace("_", "\\_");
		return "%" + escaped + "%";
	}

}
