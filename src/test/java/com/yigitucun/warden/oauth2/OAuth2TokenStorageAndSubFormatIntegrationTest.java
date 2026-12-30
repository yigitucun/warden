package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import java.security.SecureRandom;
import java.util.Map;
import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.jwk.application.LegacyV1CiphertextHelper;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.oauth2.infrastructure.WardenOAuth2AuthorizationService;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realm.domain.SubFormat;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class OAuth2TokenStorageAndSubFormatIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://client.example/callback";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private WardenOAuth2AuthorizationService authorizationService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private KeyEncryptionService keyEncryptionService;

	@Autowired
	private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;

	@Autowired
	private org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository registeredClientRepository;

	private Realm masterRealm;
	private Realm acmeRealm;
	private User alice;
	private User masterAlice;
	private OAuth2ClientWithSecret acmeClient;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.acmeRealm = this.realmService.create("acme-v41", "Acme V41");
		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.userService.setEmailVerified(this.acmeRealm.id(), this.alice.id(), true);
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), PASSWORD);

		this.masterAlice = this.userService.create(this.masterRealm.id(), "master-alice-v41", "master-alice-v41@warden.test", "Master", "Alice");
		this.userService.setEmailVerified(this.masterRealm.id(), this.masterAlice.id(), true);
		this.credentialService.setPassword(this.masterRealm.id(), this.masterAlice.id(), PASSWORD);

		this.acmeClient = this.clientService.create(
				this.acmeRealm.id(),
				"v41-web",
				new OAuth2ClientSettings(
						"V41 Web",
						List.of("client_secret_basic"),
						List.of("authorization_code", "refresh_token", "client_credentials"),
						List.of(REDIRECT_URI),
						List.of(),
						List.of("openid", "profile", "email"),
						true,
						false,
						300,
						3600
				)
		);
		this.clientService.create(
				this.masterRealm.id(),
				"v41-master-web",
				new OAuth2ClientSettings(
						"V41 Master Web",
						List.of("none"),
						List.of("authorization_code"),
						List.of(REDIRECT_URI),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						300,
						3600
				)
		);
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorization_consents").update();
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", this.acmeRealm.id()).update();
		this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :id").param("id", this.acmeRealm.id()).update();
		this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", this.acmeRealm.id()).update();
		this.userService.delete(this.acmeRealm.id(), this.alice.id());
		this.roleService.findAllByRealm(this.acmeRealm.id())
				.forEach(r -> this.roleService.delete(this.acmeRealm.id(), r.id()));
		this.realmService.delete(this.acmeRealm.id());

		this.clientService.findByClientId(this.masterRealm.id(), "v41-master-web")
				.ifPresent(c -> this.clientService.delete(this.masterRealm.id(), c.id()));
		this.userService.delete(this.masterRealm.id(), this.masterAlice.id());

		this.realmService.findByName("legacy-import-v41").ifPresent(legacy -> {
			this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", legacy.id()).update();
			this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :id").param("id", legacy.id()).update();
			this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", legacy.id()).update();
			this.realmService.delete(legacy.id());
		});
	}

	@Test
	void encryptsAllTokensAndLooksUpStrictlyBySha256HashIncludingLargeJwtOver3500Bytes() {
		Instant now = Instant.now();
		String rawState = "state-value-" + UUID.randomUUID();
		String rawAuthCode = "code-value-" + UUID.randomUUID();
		// >3.5 KB JWT payload that previously failed PostgreSQL B-Tree 2,704-byte index limit.
		String rawAccessToken = "eyJhbGciOiJSUzI1NiJ9." + "A".repeat(3800) + ".sig";
		String rawIdToken = "eyJhbGciOiJSUzI1NiJ9." + "B".repeat(3200) + ".idsig";
		String rawRefreshToken = "refresh-value-" + UUID.randomUUID();
		String rawUserCode = "USER-CODE-" + UUID.randomUUID().toString().substring(0, 8);
		String rawDeviceCode = "device-value-" + UUID.randomUUID();

		// Build properly using repository-resolved RegisteredClient inside RealmContext.
		RealmContext.callWith(this.acmeRealm, () -> {
			var registeredClient = org.springframework.security.oauth2.server.authorization.client.RegisteredClient
					.withId(this.acmeClient.client().id().toString())
					.clientId(this.acmeClient.client().clientId())
					.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
					.redirectUri(REDIRECT_URI)
					.scope("openid")
					.build();

			OAuth2Authorization auth = OAuth2Authorization.withRegisteredClient(registeredClient)
					.id("v41-auth-" + UUID.randomUUID())
					.principalName("alice")
					.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
					.authorizedScopes(Set.of("openid", "profile"))
					.attribute(OAuth2ParameterNames.STATE, rawState)
					.token(new OAuth2AuthorizationCode(rawAuthCode, now, now.plusSeconds(60)))
					.token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, rawAccessToken, now, now.plusSeconds(300), Set.of("openid")))
					.token(
							new OidcIdToken(rawIdToken, now, now.plusSeconds(300), Map.of("sub", this.alice.id().toString())),
							meta -> meta.put(
									OAuth2Authorization.Token.CLAIMS_METADATA_NAME,
									new java.util.LinkedHashMap<>(Map.of("sub", this.alice.id().toString()))
							)
					)
					.token(new OAuth2RefreshToken(rawRefreshToken, now, now.plusSeconds(3600)))
					.token(new OAuth2UserCode(rawUserCode, now, now.plusSeconds(300)))
					.token(new OAuth2DeviceCode(rawDeviceCode, now, now.plusSeconds(300)))
					.build();

			this.authorizationService.save(auth);

			// Confirm DB columns hold encrypted ciphertext (v2:k1:...) and SHA-256 hex digests, NEVER plaintext.
			Map<String, Object> row = this.jdbcClient.sql("""
					SELECT state, state_hash,
					       authorization_code_value, authorization_code_hash,
					       access_token_value, access_token_hash,
					       oidc_id_token_value, oidc_id_token_hash,
					       refresh_token_value, refresh_token_hash,
					       user_code_value, user_code_hash,
					       device_code_value, device_code_hash
					FROM oauth2_authorizations
					WHERE id = :id
					""")
					.param("id", auth.getId())
					.query()
					.singleRow();

			assertEncryptedAndHashed(row, "state", "state_hash", rawState);
			assertEncryptedAndHashed(row, "authorization_code_value", "authorization_code_hash", rawAuthCode);
			assertEncryptedAndHashed(row, "access_token_value", "access_token_hash", rawAccessToken);
			assertEncryptedAndHashed(row, "oidc_id_token_value", "oidc_id_token_hash", rawIdToken);
			assertEncryptedAndHashed(row, "refresh_token_value", "refresh_token_hash", rawRefreshToken);
			assertEncryptedAndHashed(row, "user_code_value", "user_code_hash", rawUserCode);
			assertEncryptedAndHashed(row, "device_code_value", "device_code_hash", rawDeviceCode);

			// Lookup succeeds by specific tokenType and null (any token) via hash index.
			assertThat(this.authorizationService.findByToken(rawState, new OAuth2TokenType(OAuth2ParameterNames.STATE)))
					.isNotNull()
					.extracting(a -> (String) a.getAttribute(OAuth2ParameterNames.STATE))
					.isEqualTo(rawState);
			assertThat(this.authorizationService.findByToken(rawAuthCode, new OAuth2TokenType(OAuth2ParameterNames.CODE)))
					.isNotNull()
					.extracting(a -> a.getToken(OAuth2AuthorizationCode.class).getToken().getTokenValue())
					.isEqualTo(rawAuthCode);
			assertThat(this.authorizationService.findByToken(rawAccessToken, OAuth2TokenType.ACCESS_TOKEN))
					.isNotNull()
					.extracting(a -> a.getAccessToken().getToken().getTokenValue())
					.isEqualTo(rawAccessToken);
			assertThat(this.authorizationService.findByToken(rawIdToken, new OAuth2TokenType(OidcParameterNames.ID_TOKEN)))
					.isNotNull()
					.extracting(a -> a.getToken(OidcIdToken.class).getToken().getTokenValue())
					.isEqualTo(rawIdToken);
			assertThat(this.authorizationService.findByToken(rawRefreshToken, OAuth2TokenType.REFRESH_TOKEN))
					.isNotNull()
					.extracting(a -> a.getRefreshToken().getToken().getTokenValue())
					.isEqualTo(rawRefreshToken);
			assertThat(this.authorizationService.findByToken(rawUserCode, new OAuth2TokenType(OAuth2ParameterNames.USER_CODE)))
					.isNotNull()
					.extracting(a -> a.getToken(OAuth2UserCode.class).getToken().getTokenValue())
					.isEqualTo(rawUserCode);
			assertThat(this.authorizationService.findByToken(rawDeviceCode, new OAuth2TokenType(OAuth2ParameterNames.DEVICE_CODE)))
					.isNotNull()
					.extracting(a -> a.getToken(OAuth2DeviceCode.class).getToken().getTokenValue())
					.isEqualTo(rawDeviceCode);
			assertThat(this.authorizationService.findByToken(rawAccessToken, null)).isNotNull();
			assertThat(this.authorizationService.findByToken(rawDeviceCode, null)).isNotNull();

			// Verify pre-V41 legacy unencrypted row with backfilled hash still reads cleanly.
			String legacyId = "legacy-v41-" + UUID.randomUUID();
			String legacyToken = "legacy-plaintext-access-token-" + UUID.randomUUID();
			this.jdbcClient.sql("""
					INSERT INTO oauth2_authorizations (
						id, realm_id, registered_client_id, principal_name, authorization_grant_type,
						access_token_value, access_token_hash, access_token_type, access_token_scopes
					) VALUES (
						:id, :realmId, :clientId, 'alice', 'authorization_code',
						:val, encode(sha256(convert_to(:val, 'UTF8')), 'hex'), 'Bearer', 'openid'
					)
					""")
					.param("id", legacyId)
					.param("realmId", this.acmeRealm.id())
					.param("clientId", this.acmeClient.client().id())
					.param("val", legacyToken)
					.update();
			assertThat(this.authorizationService.findByToken(legacyToken, OAuth2TokenType.ACCESS_TOKEN))
					.isNotNull()
					.extracting(a -> a.getAccessToken().getToken().getTokenValue())
					.isEqualTo(legacyToken);

			// Verify legacy v1: encrypted row still reads seamlessly alongside v2: rows.
			String legacyV1Id = "legacy-v1-" + UUID.randomUUID();
			String legacyV1Token = "legacy-v1-access-token-" + UUID.randomUUID();
			String legacyV1Ciphertext = LegacyV1CiphertextHelper.encryptLegacyV1(this.keyEncryptionService, legacyV1Token);
			assertThat(legacyV1Ciphertext).startsWith("v1:");
			this.jdbcClient.sql("""
					INSERT INTO oauth2_authorizations (
						id, realm_id, registered_client_id, principal_name, authorization_grant_type,
						access_token_value, access_token_hash, access_token_type, access_token_scopes
					) VALUES (
						:id, :realmId, :clientId, 'alice', 'authorization_code',
						:val, encode(sha256(convert_to(:rawVal, 'UTF8')), 'hex'), 'Bearer', 'openid'
					)
					""")
					.param("id", legacyV1Id)
					.param("realmId", this.acmeRealm.id())
					.param("clientId", this.acmeClient.client().id())
					.param("val", legacyV1Ciphertext)
					.param("rawVal", legacyV1Token)
					.update();
			assertThat(this.authorizationService.findByToken(legacyV1Token, OAuth2TokenType.ACCESS_TOKEN))
					.isNotNull()
					.extracting(a -> a.getAccessToken().getToken().getTokenValue())
					.isEqualTo(legacyV1Token);
			return null;
		});

		// Verify raw value B-Tree indexes were dropped and hash indexes exist.
		List<String> indexNames = this.jdbcClient.sql("""
				SELECT indexname FROM pg_indexes WHERE tablename = 'oauth2_authorizations'
				""")
				.query(String.class)
				.list();
		assertThat(indexNames)
				.contains(
						"idx_oauth2_authorizations_realm_state_hash",
						"idx_oauth2_authorizations_realm_auth_code_hash",
						"idx_oauth2_authorizations_realm_access_token_hash",
						"idx_oauth2_authorizations_realm_refresh_token_hash",
						"idx_oauth2_authorizations_realm_id_token_hash",
						"idx_oauth2_authorizations_realm_user_code_hash",
						"idx_oauth2_authorizations_realm_device_code_hash"
				)
				.doesNotContain(
						"idx_oauth2_authorizations_realm_state",
						"idx_oauth2_authorizations_realm_auth_code",
						"idx_oauth2_authorizations_realm_access_token",
						"idx_oauth2_authorizations_realm_refresh_token",
						"idx_oauth2_authorizations_realm_id_token",
						"idx_oauth2_authorizations_realm_user_code",
						"idx_oauth2_authorizations_realm_device_code"
				);
	}

	@Test
	void realmSubFormatDefaultsMigratedToUsernameNewRealmsToUuidAndPreservesM2mAndExportImport() throws Exception {
		// Newly created realm defaults to immutable UUID sub format.
		assertThat(this.acmeRealm.subFormat()).isEqualTo(SubFormat.UUID);

		// Verify DB column DEFAULT for pre-V41 / SQL-inserted rows is USERNAME.
		UUID migratedRealmId = UUID.randomUUID();
		this.jdbcClient.sql("""
				INSERT INTO realms (id, name, display_name, enabled, created_at, updated_at)
				VALUES (:id, 'migrated-v41', 'Migrated V41', true, NOW(), NOW())
				""")
				.param("id", migratedRealmId)
				.update();
		Realm migratedRealm = this.realmService.getById(migratedRealmId);
		assertThat(migratedRealm.subFormat()).isEqualTo(SubFormat.USERNAME);
		User migratedAlice = this.userService.create(migratedRealmId, "migrated-alice", "mig@v41.test", "Mig", "Alice");
		this.userService.setEmailVerified(migratedRealmId, migratedAlice.id(), true);
		this.credentialService.setPassword(migratedRealmId, migratedAlice.id(), PASSWORD);
		this.clientService.create(
				migratedRealmId,
				"v41-mig-web",
				new OAuth2ClientSettings(
						"V41 Migrated Web",
						List.of("none"),
						List.of("authorization_code"),
						List.of(REDIRECT_URI),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						300,
						3600
				)
		);

		try {
			// 1. New realm emits sub = user.id(), preferred_username = username
			Cookie aliceSession = login("acme-v41", "alice");
			JsonNode uuidTokens = performPkceFlow(aliceSession, "v41-web", this.acmeClient.rawClientSecret(), "openid profile email");
			JWTClaimsSet uuidAccess = SignedJWT.parse(uuidTokens.get("access_token").asString()).getJWTClaimsSet();
			JWTClaimsSet uuidId = SignedJWT.parse(uuidTokens.get("id_token").asString()).getJWTClaimsSet();
			assertThat(uuidAccess.getSubject()).isEqualTo(this.alice.id().toString());
			assertThat(uuidId.getSubject()).isEqualTo(this.alice.id().toString());
			assertThat(uuidId.getStringClaim("preferred_username")).isEqualTo("alice");

			JsonNode uuidUserInfo = JSON_MAPPER.readTree(this.mockMvc.perform(get("/realms/acme-v41/userinfo")
							.header(HttpHeaders.AUTHORIZATION, "Bearer " + uuidTokens.get("access_token").asString()))
					.andExpect(status().isOk())
					.andReturn().getResponse().getContentAsString());
			assertThat(uuidUserInfo.get("sub").asString()).isEqualTo(this.alice.id().toString());
			assertThat(uuidUserInfo.get("preferred_username").asString()).isEqualTo("alice");

			// 2. M2M token ALWAYS keeps sub = client_id
			JsonNode m2m = JSON_MAPPER.readTree(this.mockMvc.perform(post("/realms/acme-v41/oauth2/token")
							.with(httpBasic("v41-web", this.acmeClient.rawClientSecret()))
							.contentType(MediaType.APPLICATION_FORM_URLENCODED)
							.param("grant_type", "client_credentials"))
					.andExpect(status().isOk())
					.andReturn().getResponse().getContentAsString());
			assertThat(SignedJWT.parse(m2m.get("access_token").asString()).getJWTClaimsSet().getSubject())
					.isEqualTo("v41-web");

			// 3. Migrated (DEFAULT 'USERNAME') realm emits sub = username
			Cookie migratedSession = login("migrated-v41", "migrated-alice");
			JsonNode migratedTokens = performPkceFlowPublic("migrated-v41", migratedSession, "v41-mig-web", "openid profile");
			assertThat(SignedJWT.parse(migratedTokens.get("id_token").asString()).getJWTClaimsSet().getSubject())
					.isEqualTo("migrated-alice");

			// 4. Switching acme-v41 to USERNAME emits username as sub
			this.realmService.updateSubFormat(this.acmeRealm.id(), SubFormat.USERNAME);
			JsonNode usernameTokens = performPkceFlow(aliceSession, "v41-web", this.acmeClient.rawClientSecret(), "openid profile");
			assertThat(SignedJWT.parse(usernameTokens.get("id_token").asString()).getJWTClaimsSet().getSubject())
					.isEqualTo("alice");

			// 5. Export includes subFormat; old export without subFormat defaults to USERNAME on import
			this.realmService.updateSubFormat(this.acmeRealm.id(), SubFormat.UUID);
			String exportedJson = this.realmExportService.export(this.acmeRealm.id(), RealmExportFormat.JSON);
			assertThat(exportedJson).satisfiesAnyOf(
					s -> assertThat(s).contains("\"subFormat\" : \"UUID\""),
					s -> assertThat(s).contains("\"subFormat\":\"UUID\"")
			);

			String legacyJson = """
					{
					  "formatVersion": 1,
					  "realm": {
					    "slug": "legacy-import-v41",
					    "displayName": "Legacy Import",
					    "enabled": true,
					    "securityPolicy": {
					      "passwordMinLength": 8,
					      "passwordRequireUppercase": false,
					      "passwordRequireLowercase": false,
					      "passwordRequireDigit": false,
					      "passwordRequireSpecial": false,
					      "bruteForceEnabled": true,
					      "maxLoginFailures": 5,
					      "lockoutDurationSeconds": 900,
					      "mfaRequired": false
					    }
					  }
					}
					""";
			this.realmImportService.importConfig(
					legacyJson.getBytes(StandardCharsets.UTF_8),
					RealmExportFormat.JSON,
					RealmImportStrategy.UPSERT
			);
			assertThat(this.realmService.getByName("legacy-import-v41").subFormat())
					.isEqualTo(SubFormat.USERNAME);
		}
		finally {
			this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :id").param("id", migratedRealmId).update();
			this.jdbcClient.sql("DELETE FROM user_sessions WHERE realm_id = :id").param("id", migratedRealmId).update();
			this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", migratedRealmId).update();
			this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :id").param("id", migratedRealmId).update();
			this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", migratedRealmId).update();
			this.userService.delete(migratedRealmId, migratedAlice.id());
			this.realmService.delete(migratedRealmId);
		}
	}

	@Test
	void oauth2V2TokensSurviveMasterKeyRotationNeverLeakRawCiphertextAndRejectAadTransplant() {
		byte[] key1 = new byte[32];
		byte[] key2 = new byte[32];
		new SecureRandom().nextBytes(key1);
		new SecureRandom().nextBytes(key2);

		KeyEncryptionService k1Only = KeyEncryptionService.fromKeyring("k1", key1, Map.of());
		KeyEncryptionService k2WithK1 = KeyEncryptionService.fromKeyring("k2", key2, Map.of("k1", key1));
		KeyEncryptionService k2Only = KeyEncryptionService.fromKeyring("k2", key2, Map.of());

		WardenOAuth2AuthorizationService svcK1 = new WardenOAuth2AuthorizationService(
				this.jdbcTemplate, this.registeredClientRepository, k1Only);
		WardenOAuth2AuthorizationService svcK2WithK1 = new WardenOAuth2AuthorizationService(
				this.jdbcTemplate, this.registeredClientRepository, k2WithK1);
		WardenOAuth2AuthorizationService svcK2Only = new WardenOAuth2AuthorizationService(
				this.jdbcTemplate, this.registeredClientRepository, k2Only);

		Instant now = Instant.now();
		String rawAccessToken = "access-rot-" + UUID.randomUUID();
		String rawRefreshToken = "refresh-rot-" + UUID.randomUUID();
		String authId = "rot-auth-" + UUID.randomUUID();

		RealmContext.callWith(this.acmeRealm, () -> {
			var registeredClient = org.springframework.security.oauth2.server.authorization.client.RegisteredClient
					.withId(this.acmeClient.client().id().toString())
					.clientId(this.acmeClient.client().clientId())
					.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
					.redirectUri(REDIRECT_URI)
					.scope("openid")
					.build();

			OAuth2Authorization auth = OAuth2Authorization.withRegisteredClient(registeredClient)
					.id(authId)
					.principalName("alice")
					.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
					.authorizedScopes(Set.of("openid"))
					.token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, rawAccessToken, now, now.plusSeconds(300), Set.of("openid")))
					.token(new OAuth2RefreshToken(rawRefreshToken, now, now.plusSeconds(3600)))
					.build();

			// 1. Save with k1 -> stored as v2:k1:
			svcK1.save(auth);
			String storedAccessK1 = this.jdbcClient.sql(
							"SELECT access_token_value FROM oauth2_authorizations WHERE id = :id")
					.param("id", authId)
					.query(String.class)
					.single();
			assertThat(storedAccessK1).startsWith("v2:k1:").doesNotContain(rawAccessToken);
			assertThat(k1Only.isEncrypted(storedAccessK1)).isTrue();

			// 2. Read with k2+k1 -> decrypted cleanly (NEVER raw v2:k1:...)
			OAuth2Authorization readUnderK2 = svcK2WithK1.findByToken(rawAccessToken, OAuth2TokenType.ACCESS_TOKEN);
			assertThat(readUnderK2).isNotNull();
			assertThat(readUnderK2.getAccessToken().getToken().getTokenValue()).isEqualTo(rawAccessToken);
			assertThat(readUnderK2.getRefreshToken().getToken().getTokenValue()).isEqualTo(rawRefreshToken);

			// 3. Before re-encrypting, k2-only MUST fail loudly on v2:k1: (never leak raw v2:k1:... as plaintext!)
			org.assertj.core.api.Assertions.assertThatThrownBy(
					() -> svcK2Only.findByToken(rawAccessToken, OAuth2TokenType.ACCESS_TOKEN))
					.isInstanceOf(IllegalStateException.class)
					.hasMessageContaining("Unknown master key ID 'k1'");

			// 4. Lazy re-encryption on save under k2 -> upgrades to v2:k2: and readable by k2-only
			svcK2WithK1.save(readUnderK2);
			String storedAccessK2 = this.jdbcClient.sql(
							"SELECT access_token_value FROM oauth2_authorizations WHERE id = :id")
					.param("id", authId)
					.query(String.class)
					.single();
			assertThat(storedAccessK2).startsWith("v2:k2:").doesNotContain(rawAccessToken);
			assertThat(svcK2Only.findByToken(rawAccessToken, OAuth2TokenType.ACCESS_TOKEN))
					.isNotNull()
					.extracting(a -> a.getAccessToken().getToken().getTokenValue())
					.isEqualTo(rawAccessToken);

			// 5. Cross-column AAD transplant (copying access_token ciphertext into refresh_token column) MUST fail
			this.jdbcClient.sql("""
					UPDATE oauth2_authorizations
					SET refresh_token_value = access_token_value
					WHERE id = :id
					""")
					.param("id", authId)
					.update();
			org.assertj.core.api.Assertions.assertThatThrownBy(() -> svcK2Only.findById(authId))
					.isInstanceOf(IllegalStateException.class)
					.hasMessageContaining("Failed to decrypt");

			return null;
		});
	}

	private static void assertEncryptedAndHashed(Map<String, Object> row, String valCol, String hashCol, String plaintext) {
		String storedVal = (String) row.get(valCol);
		String storedHash = (String) row.get(hashCol);
		assertThat(storedVal).startsWith("v2:k1:").doesNotContain(plaintext);
		assertThat(storedHash).hasSize(64).isEqualTo(WardenOAuth2AuthorizationService.sha256Hex(plaintext));
	}

	private Cookie login(String realm, String username) throws Exception {
		MvcResult res = this.mockMvc.perform(post("/realms/" + realm + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		return res.getResponse().getCookie("SESSION");
	}

	private JsonNode performPkceFlow(Cookie session, String clientId, String secret, String scope) throws Exception {
		String verifier = "v41-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
		String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
				MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
		MvcResult authResult = this.mockMvc.perform(get("/realms/acme-v41/oauth2/authorize")
						.cookie(session)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", clientId)
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", scope)
						.queryParam("state", "st-" + UUID.randomUUID())
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String code = extractQueryParam(authResult.getResponse().getRedirectedUrl(), "code");
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/acme-v41/oauth2/token")
						.with(httpBasic(clientId, secret))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readTree(tokenResult.getResponse().getContentAsString());
	}

	private JsonNode performPkceFlowPublic(String realm, Cookie session, String clientId, String scope) throws Exception {
		String verifier = "v41-pkce-verifier-master-0123456789abcdefghijklmnop";
		String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
				MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
		MvcResult authResult = this.mockMvc.perform(get("/realms/" + realm + "/oauth2/authorize")
						.cookie(session)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", clientId)
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", scope)
						.queryParam("state", "st-" + UUID.randomUUID())
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String code = extractQueryParam(authResult.getResponse().getRedirectedUrl(), "code");
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/" + realm + "/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("client_id", clientId)
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readTree(tokenResult.getResponse().getContentAsString());
	}

	private static String extractQueryParam(String url, String name) {
		String raw = UriComponentsBuilder.fromUri(URI.create(url)).build().getQueryParams().getFirst(name);
		return raw != null ? URLDecoder.decode(raw, StandardCharsets.UTF_8) : null;
	}

}
