package com.yigitucun.warden.oauth2.infrastructure;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.yigitucun.warden.jwk.application.EncryptionContext;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.security.application.LoginCompletionService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.session.application.UserSessionService;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataRetrievalFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.security.jackson.CoreJacksonModule;
import org.springframework.security.jackson.SecurityJacksonModule;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.jackson.OAuth2AuthorizationServerJacksonModule;
import org.springframework.security.web.jackson.WebJacksonModule;
import org.springframework.security.web.jackson.WebServletJacksonModule;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.Assert;
import org.springframework.util.CollectionUtils;
import org.springframework.util.StringUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.DefaultTyping;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;

@Service
public class WardenOAuth2AuthorizationService implements OAuth2AuthorizationService {

	public static final String OIDC_SID_ATTRIBUTE = "com.yigitucun.warden.oauth2.OIDC_SID";
	public static final String OIDC_AUTH_TIME_ATTRIBUTE = "com.yigitucun.warden.oauth2.OIDC_AUTH_TIME";
	public static final String OIDC_AMR_ATTRIBUTE = "com.yigitucun.warden.oauth2.OIDC_AMR";

	private static final String COLUMNS = """
			id,
			realm_id,
			registered_client_id,
			principal_name,
			authorization_grant_type,
			authorized_scopes,
			attributes,
			state,
			state_hash,
			authorization_code_value,
			authorization_code_hash,
			authorization_code_issued_at,
			authorization_code_expires_at,
			authorization_code_metadata,
			access_token_value,
			access_token_hash,
			access_token_issued_at,
			access_token_expires_at,
			access_token_metadata,
			access_token_type,
			access_token_scopes,
			oidc_id_token_value,
			oidc_id_token_hash,
			oidc_id_token_issued_at,
			oidc_id_token_expires_at,
			oidc_id_token_metadata,
			refresh_token_value,
			refresh_token_hash,
			refresh_token_issued_at,
			refresh_token_expires_at,
			refresh_token_metadata,
			user_code_value,
			user_code_hash,
			user_code_issued_at,
			user_code_expires_at,
			user_code_metadata,
			device_code_value,
			device_code_hash,
			device_code_issued_at,
			device_code_expires_at,
			device_code_metadata,
			oidc_sid,
			oidc_issuer,
			oidc_subject
			""";

	private static final String SELECT_BASE = "SELECT " + COLUMNS + " FROM oauth2_authorizations WHERE realm_id = ? AND ";

	private static final String FIND_BY_ANY_TOKEN_SQL = "SELECT " + COLUMNS + " FROM ("
			+ "(SELECT " + COLUMNS + " FROM oauth2_authorizations WHERE realm_id = ? AND state_hash = ? LIMIT 1) "
			+ "UNION ALL "
			+ "(SELECT " + COLUMNS + " FROM oauth2_authorizations WHERE realm_id = ? AND authorization_code_hash = ? LIMIT 1) "
			+ "UNION ALL "
			+ "(SELECT " + COLUMNS + " FROM oauth2_authorizations WHERE realm_id = ? AND access_token_hash = ? LIMIT 1) "
			+ "UNION ALL "
			+ "(SELECT " + COLUMNS + " FROM oauth2_authorizations WHERE realm_id = ? AND oidc_id_token_hash = ? LIMIT 1) "
			+ "UNION ALL "
			+ "(SELECT " + COLUMNS + " FROM oauth2_authorizations WHERE realm_id = ? AND refresh_token_hash = ? LIMIT 1) "
			+ "UNION ALL "
			+ "(SELECT " + COLUMNS + " FROM oauth2_authorizations WHERE realm_id = ? AND user_code_hash = ? LIMIT 1) "
			+ "UNION ALL "
			+ "(SELECT " + COLUMNS + " FROM oauth2_authorizations WHERE realm_id = ? AND device_code_hash = ? LIMIT 1)"
			+ ") AS matched_authorization LIMIT 1";

	private static final String UPSERT_SQL = "INSERT INTO oauth2_authorizations (" + COLUMNS + ") "
			+ "SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? "
			+ "WHERE NOT EXISTS ("
			+ "SELECT 1 FROM oauth2_refresh_token_history "
			+ "WHERE realm_id = ? AND authorization_id = ? AND status = 'REVOKED'"
			+ ") "
			+ """
			ON CONFLICT (id) DO UPDATE SET
				registered_client_id = EXCLUDED.registered_client_id,
				principal_name = EXCLUDED.principal_name,
				authorization_grant_type = EXCLUDED.authorization_grant_type,
				authorized_scopes = EXCLUDED.authorized_scopes,
				attributes = EXCLUDED.attributes,
				state = EXCLUDED.state,
				state_hash = EXCLUDED.state_hash,
				authorization_code_value = EXCLUDED.authorization_code_value,
				authorization_code_hash = EXCLUDED.authorization_code_hash,
				authorization_code_issued_at = EXCLUDED.authorization_code_issued_at,
				authorization_code_expires_at = EXCLUDED.authorization_code_expires_at,
				authorization_code_metadata = EXCLUDED.authorization_code_metadata,
				access_token_value = EXCLUDED.access_token_value,
				access_token_hash = EXCLUDED.access_token_hash,
				access_token_issued_at = EXCLUDED.access_token_issued_at,
				access_token_expires_at = EXCLUDED.access_token_expires_at,
				access_token_metadata = EXCLUDED.access_token_metadata,
				access_token_type = EXCLUDED.access_token_type,
				access_token_scopes = EXCLUDED.access_token_scopes,
				oidc_id_token_value = EXCLUDED.oidc_id_token_value,
				oidc_id_token_hash = EXCLUDED.oidc_id_token_hash,
				oidc_id_token_issued_at = EXCLUDED.oidc_id_token_issued_at,
				oidc_id_token_expires_at = EXCLUDED.oidc_id_token_expires_at,
				oidc_id_token_metadata = EXCLUDED.oidc_id_token_metadata,
				refresh_token_value = EXCLUDED.refresh_token_value,
				refresh_token_hash = EXCLUDED.refresh_token_hash,
				refresh_token_issued_at = EXCLUDED.refresh_token_issued_at,
				refresh_token_expires_at = EXCLUDED.refresh_token_expires_at,
				refresh_token_metadata = EXCLUDED.refresh_token_metadata,
				user_code_value = EXCLUDED.user_code_value,
				user_code_hash = EXCLUDED.user_code_hash,
				user_code_issued_at = EXCLUDED.user_code_issued_at,
				user_code_expires_at = EXCLUDED.user_code_expires_at,
				user_code_metadata = EXCLUDED.user_code_metadata,
				device_code_value = EXCLUDED.device_code_value,
				device_code_hash = EXCLUDED.device_code_hash,
				device_code_issued_at = EXCLUDED.device_code_issued_at,
				device_code_expires_at = EXCLUDED.device_code_expires_at,
				device_code_metadata = EXCLUDED.device_code_metadata,
				oidc_sid = COALESCE(EXCLUDED.oidc_sid, oauth2_authorizations.oidc_sid),
				oidc_issuer = COALESCE(EXCLUDED.oidc_issuer, oauth2_authorizations.oidc_issuer),
				oidc_subject = COALESCE(EXCLUDED.oidc_subject, oauth2_authorizations.oidc_subject)
			WHERE oauth2_authorizations.realm_id = EXCLUDED.realm_id
			""";

	private static final String INSERT_REFRESH_HISTORY_SQL = """
			INSERT INTO oauth2_refresh_token_history (
				token_hash,
				realm_id,
				authorization_id,
				registered_client_id,
				principal_name,
				status,
				expires_at,
				created_at
			)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (token_hash) DO NOTHING
			""";

	private static final String REVOKE_REFRESH_HISTORY_BY_TOKEN_SQL = """
			UPDATE oauth2_refresh_token_history
			SET status = 'REVOKED'
			WHERE realm_id = ? AND token_hash = ? AND status <> 'REVOKED'
			""";

	private static final String REVOKE_REFRESH_HISTORY_BY_AUTH_SQL = """
			UPDATE oauth2_refresh_token_history
			SET status = 'REVOKED'
			WHERE realm_id = ? AND authorization_id = ? AND status <> 'REVOKED'
			""";

	private static final String EXISTS_REVOKED_HISTORY_SQL = """
			SELECT EXISTS (
				SELECT 1 FROM oauth2_refresh_token_history
				WHERE realm_id = ? AND authorization_id = ? AND status = 'REVOKED'
			)
			""";

	private static final String DELETE_SQL = "DELETE FROM oauth2_authorizations WHERE realm_id = ? AND id = ?";

	private static final String SELECT_DEVICE_POLL_STATE_FOR_UPDATE_SQL = """
			SELECT id, device_last_polled_at, device_polling_interval_seconds, device_denied
			FROM oauth2_authorizations
			WHERE realm_id = ? AND device_code_hash = ?
			FOR UPDATE
			""";

	private static final String UPDATE_DEVICE_POLL_ALLOWED_SQL = """
			UPDATE oauth2_authorizations
			SET device_last_polled_at = ?,
			    device_polling_interval_seconds = COALESCE(device_polling_interval_seconds, ?)
			WHERE realm_id = ? AND id = ?
			""";

	private static final String UPDATE_DEVICE_POLL_SLOW_DOWN_SQL = """
			UPDATE oauth2_authorizations
			SET device_last_polled_at = ?,
			    device_polling_interval_seconds = LEAST(COALESCE(device_polling_interval_seconds, ?) + ?, ?)
			WHERE realm_id = ? AND id = ?
			""";

	private static final String MARK_DEVICE_DENIED_SQL = """
			UPDATE oauth2_authorizations
			SET device_denied = TRUE
			WHERE realm_id = ? AND id = ?
			""";

	private static final String IS_DEVICE_DENIED_SQL = """
			SELECT device_denied
			FROM oauth2_authorizations
			WHERE realm_id = ? AND id = ?
			""";

	public enum DevicePollCheckResult {
		ALLOWED,
		SLOW_DOWN,
		DENIED,
		NOT_FOUND
	}

	private static final TypeReference<Map<String, Object>> MAP_TYPE_REFERENCE = new TypeReference<>() {
	};

	private final JdbcTemplate jdbcTemplate;
	private final KeyEncryptionService keyEncryptionService;
	private final @Nullable UserSessionService userSessionService;
	private final JsonMapper jsonMapper;
	private final RowMapper<OAuth2Authorization> rowMapper;

	public WardenOAuth2AuthorizationService(
			JdbcTemplate jdbcTemplate,
			RegisteredClientRepository registeredClientRepository,
			KeyEncryptionService keyEncryptionService
	) {
		this(jdbcTemplate, registeredClientRepository, keyEncryptionService, null);
	}

	@Autowired
	public WardenOAuth2AuthorizationService(
			JdbcTemplate jdbcTemplate,
			RegisteredClientRepository registeredClientRepository,
			KeyEncryptionService keyEncryptionService,
			@Nullable UserSessionService userSessionService
	) {
		this.jdbcTemplate = jdbcTemplate;
		this.keyEncryptionService = keyEncryptionService;
		this.userSessionService = userSessionService;
		this.jsonMapper = createJsonMapper();
		this.rowMapper = new AuthorizationRowMapper(registeredClientRepository, keyEncryptionService, this.jsonMapper);
	}

	@Override
	@Transactional
	public void save(OAuth2Authorization authorization) {
		Assert.notNull(authorization, "authorization cannot be null");
		UUID realmId = RealmContext.current().id();
		upsert(realmId, authorization);
	}

	@Override
	@Transactional
	public void remove(OAuth2Authorization authorization) {
		Assert.notNull(authorization, "authorization cannot be null");
		UUID realmId = RealmContext.current().id();
		jdbcTemplate.update(REVOKE_REFRESH_HISTORY_BY_AUTH_SQL, realmId, authorization.getId());
		jdbcTemplate.update(DELETE_SQL, realmId, authorization.getId());
	}

	@Override
	@Transactional(readOnly = true)
	public @Nullable OAuth2Authorization findById(String id) {
		Assert.hasText(id, "id cannot be empty");
		UUID realmId = RealmContext.current().id();
		List<OAuth2Authorization> results = jdbcTemplate.query(
				SELECT_BASE + "id = ?",
				this.rowMapper,
				realmId,
				id
		);
		return results.isEmpty() ? null : results.getFirst();
	}

	@Override
	@Transactional(readOnly = true)
	public @Nullable OAuth2Authorization findByToken(String token, @Nullable OAuth2TokenType tokenType) {
		Assert.hasText(token, "token cannot be empty");
		UUID realmId = RealmContext.current().id();
		String tokenHash = sha256Hex(token);

		List<OAuth2Authorization> results;
		if (tokenType == null) {
			results = jdbcTemplate.query(
					FIND_BY_ANY_TOKEN_SQL,
					this.rowMapper,
					realmId, tokenHash,
					realmId, tokenHash,
					realmId, tokenHash,
					realmId, tokenHash,
					realmId, tokenHash,
					realmId, tokenHash,
					realmId, tokenHash
			);
		}
		else if (OAuth2ParameterNames.STATE.equals(tokenType.getValue())) {
			results = jdbcTemplate.query(SELECT_BASE + "state_hash = ?", this.rowMapper, realmId, tokenHash);
		}
		else if (OAuth2ParameterNames.CODE.equals(tokenType.getValue())) {
			results = jdbcTemplate.query(SELECT_BASE + "authorization_code_hash = ?", this.rowMapper, realmId, tokenHash);
		}
		else if (OAuth2TokenType.ACCESS_TOKEN.equals(tokenType)) {
			results = jdbcTemplate.query(SELECT_BASE + "access_token_hash = ?", this.rowMapper, realmId, tokenHash);
		}
		else if (OidcParameterNames.ID_TOKEN.equals(tokenType.getValue())) {
			results = jdbcTemplate.query(SELECT_BASE + "oidc_id_token_hash = ?", this.rowMapper, realmId, tokenHash);
		}
		else if (OAuth2TokenType.REFRESH_TOKEN.equals(tokenType)) {
			results = jdbcTemplate.query(SELECT_BASE + "refresh_token_hash = ?", this.rowMapper, realmId, tokenHash);
		}
		else if (OAuth2ParameterNames.USER_CODE.equals(tokenType.getValue())) {
			String normalizedUserCode = OAuth2DeviceCodeSupport.normalizeUserCode(token);
			String lookupHash = normalizedUserCode != null ? sha256Hex(normalizedUserCode) : tokenHash;
			results = jdbcTemplate.query(SELECT_BASE + "user_code_hash = ?", this.rowMapper, realmId, lookupHash);
		}
		else if (OAuth2ParameterNames.DEVICE_CODE.equals(tokenType.getValue())) {
			results = jdbcTemplate.query(SELECT_BASE + "device_code_hash = ?", this.rowMapper, realmId, tokenHash);
		}
		else {
			return null;
		}
		return results.isEmpty() ? null : results.getFirst();
	}

	@Transactional
	public DevicePollCheckResult recordDevicePollingAttempt(
			UUID realmId,
			String rawDeviceCode,
			Instant now,
			int defaultIntervalSeconds
	) {
		Assert.notNull(realmId, "realmId cannot be null");
		Assert.hasText(rawDeviceCode, "rawDeviceCode cannot be empty");
		Assert.notNull(now, "now cannot be null");
		String deviceCodeHash = sha256Hex(rawDeviceCode);
		List<DevicePollState> rows = this.jdbcTemplate.query(
				SELECT_DEVICE_POLL_STATE_FOR_UPDATE_SQL,
				(rs, rowNum) -> new DevicePollState(
						rs.getString("id"),
						rs.getTimestamp("device_last_polled_at") != null
								? rs.getTimestamp("device_last_polled_at").toInstant()
								: null,
						rs.getObject("device_polling_interval_seconds", Integer.class),
						rs.getBoolean("device_denied")
				),
				realmId,
				deviceCodeHash
		);
		if (rows.isEmpty()) {
			return DevicePollCheckResult.NOT_FOUND;
		}
		DevicePollState state = rows.getFirst();
		if (state.denied()) {
			return DevicePollCheckResult.DENIED;
		}
		int effectiveInterval = state.intervalSeconds() != null ? state.intervalSeconds() : defaultIntervalSeconds;
		if (state.lastPolledAt() != null && now.isBefore(state.lastPolledAt().plusSeconds(effectiveInterval))) {
			this.jdbcTemplate.update(
					UPDATE_DEVICE_POLL_SLOW_DOWN_SQL,
					Timestamp.from(now),
					defaultIntervalSeconds,
					OAuth2DeviceCodeSupport.SLOW_DOWN_BACKOFF_INCREMENT_SECONDS,
					OAuth2DeviceCodeSupport.MAX_POLLING_INTERVAL_SECONDS,
					realmId,
					state.id()
			);
			return DevicePollCheckResult.SLOW_DOWN;
		}
		this.jdbcTemplate.update(
				UPDATE_DEVICE_POLL_ALLOWED_SQL,
				Timestamp.from(now),
				defaultIntervalSeconds,
				realmId,
				state.id()
		);
		return DevicePollCheckResult.ALLOWED;
	}

	@Transactional
	public void markDeviceDenied(UUID realmId, String authorizationId) {
		Assert.notNull(realmId, "realmId cannot be null");
		Assert.hasText(authorizationId, "authorizationId cannot be empty");
		this.jdbcTemplate.update(MARK_DEVICE_DENIED_SQL, realmId, authorizationId);
	}

	@Transactional(readOnly = true)
	public boolean isDeviceDenied(UUID realmId, String authorizationId) {
		Assert.notNull(realmId, "realmId cannot be null");
		Assert.hasText(authorizationId, "authorizationId cannot be empty");
		List<Boolean> results = this.jdbcTemplate.queryForList(
				IS_DEVICE_DENIED_SQL, Boolean.class, realmId, authorizationId);
		return !results.isEmpty() && Boolean.TRUE.equals(results.getFirst());
	}

	private record DevicePollState(
			String id,
			@Nullable Instant lastPolledAt,
			@Nullable Integer intervalSeconds,
			boolean denied
	) {
	}

	private void upsert(UUID realmId, OAuth2Authorization authorization) {
		String rawState = authorization.getAttribute(OAuth2ParameterNames.STATE);
		ProtectedValue state = protectValue(rawState, EncryptionContext.oauth2State(realmId));
		TokenFields authCode = extractTokenFields(
				authorization.getToken(OAuth2AuthorizationCode.class),
				EncryptionContext.oauth2AuthorizationCode(realmId)
		);
		TokenFields accessToken = extractTokenFields(
				authorization.getAccessToken(),
				EncryptionContext.oauth2AccessToken(realmId)
		);
		TokenFields oidcIdToken = extractTokenFields(
				authorization.getToken(OidcIdToken.class),
				EncryptionContext.oauth2OidcIdToken(realmId)
		);
		TokenFields refreshToken = extractTokenFields(
				authorization.getRefreshToken(),
				EncryptionContext.oauth2RefreshToken(realmId)
		);
		TokenFields userCode = extractTokenFields(
				authorization.getToken(OAuth2UserCode.class),
				EncryptionContext.oauth2UserCode(realmId)
		);
		TokenFields deviceCode = extractTokenFields(
				authorization.getToken(OAuth2DeviceCode.class),
				EncryptionContext.oauth2DeviceCode(realmId)
		);

		OAuth2Authorization.Token<OAuth2AccessToken> accessTokenWrapper = authorization.getAccessToken();
		String accessTokenType = accessTokenWrapper != null ? accessTokenWrapper.getToken().getTokenType().getValue() : null;
		String accessTokenScopes = accessTokenWrapper != null
				&& !CollectionUtils.isEmpty(accessTokenWrapper.getToken().getScopes())
				? StringUtils.collectionToDelimitedString(accessTokenWrapper.getToken().getScopes(), ",")
				: null;

		String authorizedScopes = !CollectionUtils.isEmpty(authorization.getAuthorizedScopes())
				? StringUtils.collectionToDelimitedString(authorization.getAuthorizedScopes(), ",")
				: null;

		String oidcSid = resolveOidcSid(realmId, authorization);
		OAuth2Authorization.Token<OidcIdToken> idTokenWrapper = authorization.getToken(OidcIdToken.class);
		String oidcIssuer = extractIdTokenClaimAsString(idTokenWrapper, "iss");
		String oidcSubject = extractIdTokenClaimAsString(idTokenWrapper, "sub");
		Map<String, Object> attributesToPersist = enrichAttributesWithAuthTime(authorization.getAttributes());

		UUID clientId = UUID.fromString(authorization.getRegisteredClientId());
		int affected = jdbcTemplate.update(
				UPSERT_SQL,
				authorization.getId(),
				realmId,
				clientId,
				authorization.getPrincipalName(),
				authorization.getAuthorizationGrantType().getValue(),
				authorizedScopes,
				writeMap(attributesToPersist),
				state.encryptedValue(), state.hash(),
				authCode.value(), authCode.hash(), authCode.issuedAt(), authCode.expiresAt(), authCode.metadata(),
				accessToken.value(), accessToken.hash(), accessToken.issuedAt(), accessToken.expiresAt(), accessToken.metadata(),
				accessTokenType, accessTokenScopes,
				oidcIdToken.value(), oidcIdToken.hash(), oidcIdToken.issuedAt(), oidcIdToken.expiresAt(), oidcIdToken.metadata(),
				refreshToken.value(), refreshToken.hash(), refreshToken.issuedAt(), refreshToken.expiresAt(), refreshToken.metadata(),
				userCode.value(), userCode.hash(), userCode.issuedAt(), userCode.expiresAt(), userCode.metadata(),
				deviceCode.value(), deviceCode.hash(), deviceCode.issuedAt(), deviceCode.expiresAt(), deviceCode.metadata(),
				oidcSid, oidcIssuer, oidcSubject,
				realmId, authorization.getId()
		);
		if (affected == 0) {
			Boolean familyRevoked = jdbcTemplate.queryForObject(
					EXISTS_REVOKED_HISTORY_SQL, Boolean.class, realmId, authorization.getId());
			if (Boolean.TRUE.equals(familyRevoked)) {
				throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
			}
			throw new DataRetrievalFailureException(
					"Cross-realm authorization ID collision for id '" + authorization.getId() + "'");
		}
		syncRefreshTokenHistory(realmId, clientId, authorization, refreshToken);
	}

	private @Nullable String resolveOidcSid(UUID realmId, OAuth2Authorization authorization) {
		Object existingAttr = authorization.getAttribute(OIDC_SID_ATTRIBUTE);
		if (existingAttr instanceof String sid && StringUtils.hasText(sid)) {
			return sid;
		}
		String idTokenSid = extractIdTokenClaimAsString(authorization.getToken(OidcIdToken.class), "sid");
		if (StringUtils.hasText(idTokenSid)) {
			return idTokenSid;
		}
		if (this.userSessionService != null
				&& RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
			HttpSession httpSession = attrs.getRequest().getSession(false);
			if (httpSession != null) {
				return this.userSessionService.findActiveOidcSid(realmId, httpSession.getId()).orElse(null);
			}
		}
		return null;
	}

	private static Map<String, Object> enrichAttributesWithAuthTime(Map<String, Object> attributes) {
		boolean hasAuthTime = attributes.containsKey(OIDC_AUTH_TIME_ATTRIBUTE);
		boolean hasAmr = attributes.containsKey(OIDC_AMR_ATTRIBUTE);
		if (hasAuthTime && hasAmr) {
			return attributes;
		}
		Long authTimeEpochSecond = hasAuthTime ? null : resolveSessionAuthTimeEpochSecond();
		String amr = hasAmr ? null : resolveSessionAmr();
		if (authTimeEpochSecond == null && amr == null) {
			return attributes;
		}
		Map<String, Object> enriched = new LinkedHashMap<>(attributes);
		if (authTimeEpochSecond != null) {
			enriched.put(OIDC_AUTH_TIME_ATTRIBUTE, Long.toString(authTimeEpochSecond));
		}
		if (amr != null) {
			enriched.put(OIDC_AMR_ATTRIBUTE, amr);
		}
		return enriched;
	}

	private static @Nullable Long resolveSessionAuthTimeEpochSecond() {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
			HttpSession httpSession = attrs.getRequest().getSession(false);
			if (httpSession != null) {
				Object value = httpSession.getAttribute(LoginCompletionService.AUTH_TIME_SESSION_ATTRIBUTE);
				if (value instanceof Instant instant) {
					return instant.getEpochSecond();
				}
				if (value instanceof Number number) {
					return number.longValue();
				}
			}
		}
		return null;
	}

	private static @Nullable String resolveSessionAmr() {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
			HttpSession httpSession = attrs.getRequest().getSession(false);
			if (httpSession != null) {
				Object value = httpSession.getAttribute(LoginCompletionService.AUTH_METHODS_SESSION_ATTRIBUTE);
				if (value instanceof String amr && StringUtils.hasText(amr)) {
					return amr.trim();
				}
			}
		}
		return null;
	}

	private static @Nullable String extractIdTokenClaimAsString(
			OAuth2Authorization.@Nullable Token<OidcIdToken> idTokenWrapper,
			String claimName
	) {
		if (idTokenWrapper == null) {
			return null;
		}
		Map<String, Object> claims = idTokenWrapper.getClaims();
		Object value = claims != null ? claims.get(claimName) : null;
		if (value == null && idTokenWrapper.getToken() != null) {
			value = idTokenWrapper.getToken().getClaim(claimName);
		}
		if (value == null) {
			return null;
		}
		String text = value.toString();
		return StringUtils.hasText(text) ? text : null;
	}

	private void syncRefreshTokenHistory(
			UUID realmId,
			UUID clientId,
			OAuth2Authorization authorization,
			TokenFields refreshTokenFields
	) {
		OAuth2Authorization.Token<OAuth2RefreshToken> refreshTokenWrapper = authorization.getRefreshToken();
		if (refreshTokenWrapper == null || refreshTokenFields.hash() == null) {
			return;
		}
		if (refreshTokenWrapper.isInvalidated()) {
			jdbcTemplate.update(REVOKE_REFRESH_HISTORY_BY_TOKEN_SQL, realmId, refreshTokenFields.hash());
			return;
		}
		Instant issuedAt = refreshTokenWrapper.getToken().getIssuedAt();
		Instant createdAt = issuedAt != null ? issuedAt : Instant.now();
		Instant expiresAt = refreshTokenWrapper.getToken().getExpiresAt();
		Instant effectiveExpiresAt = expiresAt != null ? expiresAt : createdAt.plusSeconds(604_800L);
		jdbcTemplate.update(
				INSERT_REFRESH_HISTORY_SQL,
				refreshTokenFields.hash(),
				realmId,
				authorization.getId(),
				clientId,
				authorization.getPrincipalName(),
				"ACTIVE",
				Timestamp.from(effectiveExpiresAt),
				Timestamp.from(createdAt)
		);
	}

	private TokenFields extractTokenFields(
			OAuth2Authorization.@Nullable Token<? extends OAuth2Token> token,
			EncryptionContext context
	) {
		if (token == null) {
			return TokenFields.EMPTY;
		}
		OAuth2Token value = token.getToken();
		ProtectedValue protectedValue = protectValue(value.getTokenValue(), context);
		return new TokenFields(
				protectedValue.encryptedValue(),
				protectedValue.hash(),
				toTimestamp(value.getIssuedAt()),
				toTimestamp(value.getExpiresAt()),
				writeMap(token.getMetadata())
		);
	}

	private ProtectedValue protectValue(@Nullable String rawValue, EncryptionContext context) {
		if (!StringUtils.hasText(rawValue)) {
			return ProtectedValue.EMPTY;
		}
		return new ProtectedValue(this.keyEncryptionService.encrypt(rawValue, context), sha256Hex(rawValue));
	}

	public static String sha256Hex(String value) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 algorithm not available", ex);
		}
	}

	private String writeMap(Map<String, Object> data) {
		try {
			return this.jsonMapper.writeValueAsString(data);
		}
		catch (Exception ex) {
			throw new IllegalArgumentException("Failed to serialize OAuth2 authorization metadata", ex);
		}
	}

	private static @Nullable Timestamp toTimestamp(@Nullable Instant instant) {
		return instant != null ? Timestamp.from(instant) : null;
	}

	static JsonMapper createJsonMapper() {
		// Instantiate Spring Security 7 Jackson 3 modules statically so GraalVM Native Image
		// does not drop mixins/PolymorphicTypeValidator entries via dynamic ClassUtils.forName.
		List<SecurityJacksonModule> modules = List.of(
				new CoreJacksonModule(),
				new WebJacksonModule(),
				new WebServletJacksonModule(),
				new OAuth2AuthorizationServerJacksonModule()
		);
		BasicPolymorphicTypeValidator.Builder typeValidatorBuilder = BasicPolymorphicTypeValidator.builder()
				.allowIfSubType(WardenUserDetails.class)
				.allowIfSubType(String[].class);
		for (SecurityJacksonModule module : modules) {
			module.configurePolymorphicTypeValidator(typeValidatorBuilder);
		}
		JsonMapper.Builder builder = JsonMapper.builder();
		for (SecurityJacksonModule module : modules) {
			builder.addModule(module);
		}
		return builder
				.activateDefaultTyping(typeValidatorBuilder.build(), DefaultTyping.NON_FINAL, JsonTypeInfo.As.PROPERTY)
				.addMixIn(WardenUserDetails.class, WardenUserDetailsMixin.class)
				.build();
	}

	private record ProtectedValue(@Nullable String encryptedValue, @Nullable String hash) {

		private static final ProtectedValue EMPTY = new ProtectedValue(null, null);

	}

	private record TokenFields(
			@Nullable String value,
			@Nullable String hash,
			@Nullable Timestamp issuedAt,
			@Nullable Timestamp expiresAt,
			@Nullable String metadata
	) {

		private static final TokenFields EMPTY = new TokenFields(null, null, null, null, null);

	}

	private static final class AuthorizationRowMapper implements RowMapper<OAuth2Authorization> {

		private final RegisteredClientRepository registeredClientRepository;
		private final KeyEncryptionService keyEncryptionService;
		private final JsonMapper jsonMapper;

		private AuthorizationRowMapper(
				RegisteredClientRepository registeredClientRepository,
				KeyEncryptionService keyEncryptionService,
				JsonMapper jsonMapper
		) {
			this.registeredClientRepository = registeredClientRepository;
			this.keyEncryptionService = keyEncryptionService;
			this.jsonMapper = jsonMapper;
		}

		@Override
		@SuppressWarnings("unchecked")
		public OAuth2Authorization mapRow(ResultSet rs, int rowNum) throws SQLException {
			UUID realmId = rs.getObject("realm_id", UUID.class);
			if (realmId == null) {
				throw new DataRetrievalFailureException("OAuth2 authorization row is missing realm_id");
			}
			String registeredClientId = rs.getObject("registered_client_id", UUID.class).toString();
			RegisteredClient registeredClient = this.registeredClientRepository.findById(registeredClientId);
			if (registeredClient == null) {
				throw new DataRetrievalFailureException("The RegisteredClient with id '" + registeredClientId
						+ "' was not found in the RegisteredClientRepository.");
			}

			OAuth2Authorization.Builder builder = OAuth2Authorization.withRegisteredClient(registeredClient)
					.id(rs.getString("id"))
					.principalName(rs.getString("principal_name"))
					.authorizationGrantType(new AuthorizationGrantType(rs.getString("authorization_grant_type")));

			String authorizedScopesString = rs.getString("authorized_scopes");
			if (authorizedScopesString != null) {
				builder.authorizedScopes(StringUtils.commaDelimitedListToSet(authorizedScopesString));
			}

			Map<String, Object> attributes = parseMap(rs.getString("attributes"));
			builder.attributes(attrs -> attrs.putAll(attributes));

			String oidcSid = rs.getString("oidc_sid");
			if (StringUtils.hasText(oidcSid)) {
				builder.attribute(OIDC_SID_ATTRIBUTE, oidcSid);
			}

			String state = decryptIfEncrypted(rs.getString("state"), EncryptionContext.oauth2State(realmId));
			if (StringUtils.hasText(state)) {
				builder.attribute(OAuth2ParameterNames.STATE, state);
			}

			String authCodeValue = decryptIfEncrypted(
					rs.getString("authorization_code_value"),
					EncryptionContext.oauth2AuthorizationCode(realmId)
			);
			if (StringUtils.hasText(authCodeValue)) {
				Instant issuedAt = toInstant(rs.getTimestamp("authorization_code_issued_at"));
				Instant expiresAt = toInstant(rs.getTimestamp("authorization_code_expires_at"));
				Map<String, Object> metadata = parseMap(rs.getString("authorization_code_metadata"));
				OAuth2AuthorizationCode authCode = new OAuth2AuthorizationCode(authCodeValue, issuedAt, expiresAt);
				builder.token(authCode, m -> m.putAll(metadata));
			}

			String accessTokenValue = decryptIfEncrypted(
					rs.getString("access_token_value"),
					EncryptionContext.oauth2AccessToken(realmId)
			);
			if (StringUtils.hasText(accessTokenValue)) {
				Instant issuedAt = toInstant(rs.getTimestamp("access_token_issued_at"));
				Instant expiresAt = toInstant(rs.getTimestamp("access_token_expires_at"));
				Map<String, Object> metadata = parseMap(rs.getString("access_token_metadata"));
				OAuth2AccessToken.TokenType tokenType = resolveAccessTokenType(rs.getString("access_token_type"));
				Set<String> scopes = Collections.emptySet();
				String accessTokenScopes = rs.getString("access_token_scopes");
				if (accessTokenScopes != null) {
					scopes = StringUtils.commaDelimitedListToSet(accessTokenScopes);
				}
				OAuth2AccessToken accessToken = new OAuth2AccessToken(
						tokenType, accessTokenValue, issuedAt, expiresAt, scopes);
				builder.token(accessToken, m -> m.putAll(metadata));
			}

			String oidcIdTokenValue = decryptIfEncrypted(
					rs.getString("oidc_id_token_value"),
					EncryptionContext.oauth2OidcIdToken(realmId)
			);
			if (StringUtils.hasText(oidcIdTokenValue)) {
				Instant issuedAt = toInstant(rs.getTimestamp("oidc_id_token_issued_at"));
				Instant expiresAt = toInstant(rs.getTimestamp("oidc_id_token_expires_at"));
				Map<String, Object> metadata = parseMap(rs.getString("oidc_id_token_metadata"));
				Map<String, Object> claims = (Map<String, Object>) metadata
						.get(OAuth2Authorization.Token.CLAIMS_METADATA_NAME);
				if (claims == null) {
					claims = Collections.emptyMap();
				}
				OidcIdToken oidcIdToken = new OidcIdToken(oidcIdTokenValue, issuedAt, expiresAt, claims);
				builder.token(oidcIdToken, m -> m.putAll(metadata));
			}

			String refreshTokenValue = decryptIfEncrypted(
					rs.getString("refresh_token_value"),
					EncryptionContext.oauth2RefreshToken(realmId)
			);
			if (StringUtils.hasText(refreshTokenValue)) {
				Instant issuedAt = toInstant(rs.getTimestamp("refresh_token_issued_at"));
				Instant expiresAt = toInstant(rs.getTimestamp("refresh_token_expires_at"));
				Map<String, Object> metadata = parseMap(rs.getString("refresh_token_metadata"));
				OAuth2RefreshToken refreshToken = new OAuth2RefreshToken(refreshTokenValue, issuedAt, expiresAt);
				builder.token(refreshToken, m -> m.putAll(metadata));
			}

			String userCodeValue = decryptIfEncrypted(
					rs.getString("user_code_value"),
					EncryptionContext.oauth2UserCode(realmId)
			);
			if (StringUtils.hasText(userCodeValue)) {
				Instant issuedAt = toInstant(rs.getTimestamp("user_code_issued_at"));
				Instant expiresAt = toInstant(rs.getTimestamp("user_code_expires_at"));
				Map<String, Object> metadata = parseMap(rs.getString("user_code_metadata"));
				OAuth2UserCode userCode = new OAuth2UserCode(userCodeValue, issuedAt, expiresAt);
				builder.token(userCode, m -> m.putAll(metadata));
			}

			String deviceCodeValue = decryptIfEncrypted(
					rs.getString("device_code_value"),
					EncryptionContext.oauth2DeviceCode(realmId)
			);
			if (StringUtils.hasText(deviceCodeValue)) {
				Instant issuedAt = toInstant(rs.getTimestamp("device_code_issued_at"));
				Instant expiresAt = toInstant(rs.getTimestamp("device_code_expires_at"));
				Map<String, Object> metadata = parseMap(rs.getString("device_code_metadata"));
				OAuth2DeviceCode deviceCode = new OAuth2DeviceCode(deviceCodeValue, issuedAt, expiresAt);
				builder.token(deviceCode, m -> m.putAll(metadata));
			}

			return builder.build();
		}

		private @Nullable String decryptIfEncrypted(@Nullable String storedValue, EncryptionContext context) {
			if (!StringUtils.hasText(storedValue)) {
				return null;
			}
			// Gracefully read pre-V41 plaintext rows until existing tokens expire.
			if (this.keyEncryptionService.isEncrypted(storedValue)) {
				return this.keyEncryptionService.decrypt(storedValue, context);
			}
			return storedValue;
		}

		private Map<String, Object> parseMap(@Nullable String data) {
			if (!StringUtils.hasText(data)) {
				return Collections.emptyMap();
			}
			try {
				return this.jsonMapper.readValue(data, MAP_TYPE_REFERENCE);
			}
			catch (Exception ex) {
				throw new IllegalArgumentException("Failed to deserialize OAuth2 authorization metadata", ex);
			}
		}

		private static @Nullable Instant toInstant(@Nullable Timestamp timestamp) {
			return timestamp != null ? timestamp.toInstant() : null;
		}

		private static OAuth2AccessToken.TokenType resolveAccessTokenType(@Nullable String tokenType) {
			if (OAuth2AccessToken.TokenType.BEARER.getValue().equalsIgnoreCase(tokenType)) {
				return OAuth2AccessToken.TokenType.BEARER;
			}
			if (OAuth2AccessToken.TokenType.DPOP.getValue().equalsIgnoreCase(tokenType)) {
				return OAuth2AccessToken.TokenType.DPOP;
			}
			throw new IllegalArgumentException("Unsupported access_token_type: " + tokenType);
		}

	}

}
