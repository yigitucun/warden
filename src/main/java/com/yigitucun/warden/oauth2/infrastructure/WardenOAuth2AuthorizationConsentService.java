package com.yigitucun.warden.oauth2.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.oauth2.application.OAuth2UserConsentService;
import com.yigitucun.warden.oauth2.application.UserConsentSummary;
import com.yigitucun.warden.realm.application.RealmContext;
import org.jspecify.annotations.Nullable;
import org.springframework.dao.DataRetrievalFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

@Service
public class WardenOAuth2AuthorizationConsentService
		implements OAuth2AuthorizationConsentService, OAuth2UserConsentService {

	private static final String SELECT_SQL = """
			SELECT registered_client_id, principal_name, authorities
			FROM oauth2_authorization_consents
			WHERE realm_id = ? AND registered_client_id = ? AND principal_name = ?
			""";

	private static final String UPSERT_SQL = """
			INSERT INTO oauth2_authorization_consents (realm_id, registered_client_id, principal_name, authorities)
			VALUES (?, ?, ?, ?)
			ON CONFLICT (realm_id, registered_client_id, principal_name)
			DO UPDATE SET authorities = EXCLUDED.authorities
			""";

	private static final String DELETE_SQL = """
			DELETE FROM oauth2_authorization_consents
			WHERE realm_id = ? AND registered_client_id = ? AND principal_name = ?
			""";

	private static final String LIST_BY_REALM_AND_PRINCIPAL_SQL = """
			SELECT c.registered_client_id, cl.client_id, cl.client_name, c.authorities
			FROM oauth2_authorization_consents c
			JOIN oauth2_clients cl ON cl.realm_id = c.realm_id AND cl.id = c.registered_client_id
			WHERE c.realm_id = ? AND c.principal_name = ?
			ORDER BY cl.client_name ASC, cl.client_id ASC
			""";

	private static final String AUTHORITY_SCOPE_PREFIX = "SCOPE_";

	private final JdbcTemplate jdbcTemplate;
	private final RowMapper<OAuth2AuthorizationConsent> rowMapper;

	public WardenOAuth2AuthorizationConsentService(
			JdbcTemplate jdbcTemplate,
			RegisteredClientRepository registeredClientRepository
	) {
		this.jdbcTemplate = jdbcTemplate;
		this.rowMapper = new ConsentRowMapper(registeredClientRepository);
	}

	@Override
	@Transactional
	public void save(OAuth2AuthorizationConsent authorizationConsent) {
		Assert.notNull(authorizationConsent, "authorizationConsent cannot be null");
		UUID realmId = RealmContext.current().id();
		UUID registeredClientId = UUID.fromString(authorizationConsent.getRegisteredClientId());

		Set<String> authorities = new HashSet<>();
		for (GrantedAuthority authority : authorizationConsent.getAuthorities()) {
			authorities.add(authority.getAuthority());
		}

		jdbcTemplate.update(
				UPSERT_SQL,
				realmId,
				registeredClientId,
				authorizationConsent.getPrincipalName(),
				StringUtils.collectionToDelimitedString(authorities, ",")
		);
	}

	@Override
	@Transactional
	public void remove(OAuth2AuthorizationConsent authorizationConsent) {
		Assert.notNull(authorizationConsent, "authorizationConsent cannot be null");
		UUID realmId = RealmContext.current().id();
		UUID registeredClientId = parseUuid(authorizationConsent.getRegisteredClientId());
		if (registeredClientId == null) {
			return;
		}
		jdbcTemplate.update(DELETE_SQL, realmId, registeredClientId, authorizationConsent.getPrincipalName());
	}

	@Override
	@Transactional(readOnly = true)
	public @Nullable OAuth2AuthorizationConsent findById(String registeredClientId, String principalName) {
		Assert.hasText(registeredClientId, "registeredClientId cannot be empty");
		Assert.hasText(principalName, "principalName cannot be empty");
		UUID clientUuid = parseUuid(registeredClientId);
		if (clientUuid == null) {
			return null;
		}
		UUID realmId = RealmContext.current().id();
		List<OAuth2AuthorizationConsent> results = jdbcTemplate.query(
				SELECT_SQL,
				this.rowMapper,
				realmId,
				clientUuid,
				principalName
		);
		return results.isEmpty() ? null : results.getFirst();
	}

	@Override
	@Transactional(readOnly = true)
	public List<UserConsentSummary> findConsentsByRealmAndPrincipal(UUID realmId, String principalName) {
		Assert.notNull(realmId, "realmId cannot be null");
		Assert.hasText(principalName, "principalName cannot be empty");
		return this.jdbcTemplate.query(
				LIST_BY_REALM_AND_PRINCIPAL_SQL,
				(rs, rowNum) -> {
					UUID registeredClientId = rs.getObject("registered_client_id", UUID.class);
					String clientId = rs.getString("client_id");
					String clientName = rs.getString("client_name");
					List<String> scopes = parseScopesFromAuthorities(rs.getString("authorities"));
					return new UserConsentSummary(registeredClientId, clientId, clientName, scopes);
				},
				realmId,
				principalName
		);
	}

	@Override
	@Transactional
	public boolean revokeConsent(UUID realmId, UUID registeredClientId, String principalName) {
		Assert.notNull(realmId, "realmId cannot be null");
		Assert.notNull(registeredClientId, "registeredClientId cannot be null");
		Assert.hasText(principalName, "principalName cannot be empty");
		int deleted = this.jdbcTemplate.update(DELETE_SQL, realmId, registeredClientId, principalName);
		return deleted > 0;
	}

	private static List<String> parseScopesFromAuthorities(@Nullable String authorities) {
		if (authorities == null || authorities.isBlank()) {
			return List.of();
		}
		List<String> scopes = new ArrayList<>();
		for (String authority : StringUtils.commaDelimitedListToSet(authorities)) {
			if (authority.startsWith(AUTHORITY_SCOPE_PREFIX)) {
				String scope = authority.substring(AUTHORITY_SCOPE_PREFIX.length());
				if (!scope.isBlank()) {
					scopes.add(scope);
				}
			}
		}
		Collections.sort(scopes);
		return scopes;
	}

	private static @Nullable UUID parseUuid(String value) {
		try {
			return UUID.fromString(value);
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

	private static final class ConsentRowMapper implements RowMapper<OAuth2AuthorizationConsent> {

		private final RegisteredClientRepository registeredClientRepository;

		private ConsentRowMapper(RegisteredClientRepository registeredClientRepository) {
			this.registeredClientRepository = registeredClientRepository;
		}

		@Override
		public OAuth2AuthorizationConsent mapRow(ResultSet rs, int rowNum) throws SQLException {
			String registeredClientId = rs.getObject("registered_client_id", UUID.class).toString();
			RegisteredClient registeredClient = this.registeredClientRepository.findById(registeredClientId);
			if (registeredClient == null) {
				throw new DataRetrievalFailureException("The RegisteredClient with id '" + registeredClientId
						+ "' was not found in the RegisteredClientRepository.");
			}

			String principalName = rs.getString("principal_name");
			OAuth2AuthorizationConsent.Builder builder = OAuth2AuthorizationConsent.withId(
					registeredClientId, principalName);
			String authorities = rs.getString("authorities");
			if (authorities != null) {
				for (String authority : StringUtils.commaDelimitedListToSet(authorities)) {
					builder.authority(new SimpleGrantedAuthority(authority));
				}
			}
			return builder.build();
		}

	}

}
