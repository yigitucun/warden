package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.application.RealmBrandingUpdate;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.ClaimTemplateRule;
import com.yigitucun.warden.client.domain.ClaimTemplateSource;
import com.yigitucun.warden.client.domain.ClaimTemplateTarget;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminService;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.jwk.application.Ed25519JcaSupport;
import com.yigitucun.warden.jwk.application.JwkKeyService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.oauth2.infrastructure.WardenOAuth2AuthorizationService;
import com.yigitucun.warden.permission.application.PermissionService;
import com.yigitucun.warden.permission.domain.Permission;
import com.yigitucun.warden.ratelimit.application.RateLimiter;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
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
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.LIST;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class OAuth2DeviceFlowIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String DEVICE_GRANT_TYPE = OAuth2ClientService.GRANT_TYPE_DEVICE_CODE;
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_TAG_PATTERN = Pattern.compile("<style\\b", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN = Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);
	private static final Pattern USER_CODE_PATTERN = Pattern.compile("^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}$");

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RealmBrandingService realmBrandingService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private PermissionService permissionService;

	@Autowired
	private GroupService groupService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private DelegatedRealmAdminService delegatedRealmAdminService;

	@Autowired
	private JwkKeyService jwkKeyService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private RateLimiter rateLimiter;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private OAuth2ClientWithSecret confidentialDeviceClient;
	private OAuth2ClientWithSecret publicDeviceClient;
	private OAuth2ClientWithSecret noDeviceGrantConfidentialClient;
	private OAuth2ClientWithSecret noDeviceGrantPublicClient;
	private OAuth2ClientWithSecret globexDeviceClient;

	@BeforeEach
	void setUp() {
		this.rateLimiter.clear();
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.acmeRealm = this.realmService.updateDeviceFlowSettings(this.acmeRealm.id(), 480, 7);
		this.globexRealm = this.realmService.create("globex", "Globex Inc");

		this.realmBrandingService.save(this.acmeRealm.id(), new RealmBrandingUpdate(
				"Acme Identity",
				"https://cdn.acme.test/logo.svg",
				null,
				"https://cdn.acme.test/favicon.ico",
				"#2563eb",
				null,
				null,
				null,
				null,
				null,
				"lg",
				"mailto:support@acme.test",
				"https://acme.test/privacy",
				null,
				"Acme Device Footer"
		));

		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), USER_PASSWORD);

		Role operatorRole = this.roleService.create(this.acmeRealm.id(), "device-operator", "Device operator role");
		Permission readDevices = this.permissionService.create(this.acmeRealm.id(), "devices:read", "Read devices");
		this.permissionService.assignPermissionToRole(this.acmeRealm.id(), operatorRole.id(), readDevices.id());
		this.roleService.assignRoleToUser(this.acmeRealm.id(), this.alice.id(), operatorRole.id());

		Group opsGroup = this.groupService.create(this.acmeRealm.id(), "homelab-ops", "Homelab operations");
		this.groupService.addMember(this.acmeRealm.id(), opsGroup.id(), this.alice.id());

		this.confidentialDeviceClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-tv",
				new OAuth2ClientSettings(
						"Acme Smart TV",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(DEVICE_GRANT_TYPE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of(),
						List.of(),
						List.of("openid", "profile", "email", "groups"),
						false,
						false, // Even with requireConsent=false, GET MUST NEVER auto-approve!
						true,
						900,
						2_592_000,
						OAuth2ApplicationType.GENERIC,
						true,
						null,
						List.of(),
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						null,
						ClientLoginExperience.INDIVIDUALS,
						false,
						false,
						null,
						false,
						List.of(new ClaimTemplateRule(
								"device_tier",
								ClaimTemplateSource.STATIC,
								null,
								"enterprise",
								ClaimTemplateTarget.BOTH
						))
				)
		);

		this.publicDeviceClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-cli",
				new OAuth2ClientSettings(
						"Acme CLI",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(DEVICE_GRANT_TYPE),
						List.of(),
						List.of(),
						List.of("openid", "profile", "groups"),
						true,
						false,
						true,
						900,
						2_592_000
				)
		);

		this.noDeviceGrantConfidentialClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-web-only",
				new OAuth2ClientSettings(
						"Acme Web Only",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://app.acme.test/callback"),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						false,
						900,
						2_592_000
				)
		);

		this.noDeviceGrantPublicClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-spa-only",
				new OAuth2ClientSettings(
						"Acme SPA Only",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://spa.acme.test/callback"),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						false,
						900,
						2_592_000
				)
		);

		this.globexDeviceClient = this.clientService.create(
				this.globexRealm.id(),
				"globex-cli",
				new OAuth2ClientSettings(
						"Globex CLI",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(DEVICE_GRANT_TYPE),
						List.of(),
						List.of(),
						List.of("openid", "profile"),
						true,
						true,
						false,
						900,
						2_592_000
				)
		);

		this.jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		this.rateLimiter.clear();
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jwkKeyRepository.deleteAll();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.clientService.findAllByRealm(realm.id())
						.forEach(client -> this.clientService.delete(realm.id(), client.id()));
				this.groupService.findAllByRealm(realm.id())
						.forEach(group -> this.groupService.delete(realm.id(), group.id()));
				this.userService.findAllByRealm(realm.id()).forEach(user -> {
					this.credentialService.deleteAllForUser(realm.id(), user.id());
					this.userService.delete(realm.id(), user.id());
				});
				this.roleService.findAllByRealm(realm.id())
						.forEach(role -> this.roleService.delete(realm.id(), role.id()));
				this.permissionService.findAllByRealm(realm.id())
						.forEach(permission -> this.permissionService.delete(realm.id(), permission.id()));
				this.realmService.delete(realm.id());
			}
		}
	}

	@Test
	void discoveryEndpointsAdvertiseDeviceEndpointAndGrantType() throws Exception {
		this.mockMvc.perform(get("/realms/acme/.well-known/openid-configuration"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.issuer").value("http://localhost/realms/acme"))
				.andExpect(jsonPath("$.device_authorization_endpoint")
						.value("http://localhost/realms/acme/oauth2/device_authorization"))
				.andExpect(jsonPath("$.grant_types_supported", hasItem(DEVICE_GRANT_TYPE)));

		this.mockMvc.perform(get("/.well-known/oauth-authorization-server/realms/acme"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.issuer").value("http://localhost/realms/acme"))
				.andExpect(jsonPath("$.device_authorization_endpoint")
						.value("http://localhost/realms/acme/oauth2/device_authorization"))
				.andExpect(jsonPath("$.grant_types_supported", hasItem(DEVICE_GRANT_TYPE)));
	}

	@Test
	void confidentialClientDeviceFlowEnforcesAntiPhishingSlowDownIdTokenClaimsPermissionsAndOneTimeUse()
			throws Exception {
		// 1. Device authorization request returns RFC 8628 fields including realm TTL & interval
		MvcResult deviceAuthResult = this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("scope", "openid profile groups"))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> deviceAuthBody = JSON_MAPPER.readValue(
				deviceAuthResult.getResponse().getContentAsString(), MAP_TYPE);
		String deviceCode = (String) deviceAuthBody.get("device_code");
		String userCode = (String) deviceAuthBody.get("user_code");
		String verificationUri = (String) deviceAuthBody.get("verification_uri");
		String verificationUriComplete = (String) deviceAuthBody.get("verification_uri_complete");
		int expiresIn = ((Number) deviceAuthBody.get("expires_in")).intValue();
		int interval = ((Number) deviceAuthBody.get("interval")).intValue();

		assertThat(deviceCode).isNotBlank();
		assertThat(userCode).matches(USER_CODE_PATTERN);
		assertThat(verificationUri).isEqualTo("http://localhost/realms/acme/oauth2/device_verification");
		assertThat(verificationUriComplete)
				.isEqualTo("http://localhost/realms/acme/oauth2/device_verification?user_code=" + userCode);
		assertThat(expiresIn).isBetween(475, 480);
		assertThat(interval).isEqualTo(7);

		// Raw device_code & user_code must never be stored in plaintext in DB
		String storedValues = this.jdbcClient.sql(
						"SELECT COALESCE(device_code_value, '') || '|' || COALESCE(user_code_value, '') "
								+ "FROM oauth2_authorizations WHERE realm_id = :realmId AND device_code_hash = :hash")
				.param("realmId", this.acmeRealm.id())
				.param("hash", WardenOAuth2AuthorizationService.sha256Hex(deviceCode))
				.query(String.class)
				.single();
		assertThat(storedValues).doesNotContain(deviceCode).doesNotContain(userCode);

		// 2. First poll before approval -> authorization_pending
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("device_code", deviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("authorization_pending"));

		// 3. Polling faster than interval -> slow_down (+5s backoff persisted)
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("device_code", deviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("slow_down"));

		Integer backedOffInterval = this.jdbcClient.sql(
						"SELECT device_polling_interval_seconds FROM oauth2_authorizations "
								+ "WHERE realm_id = :realmId AND device_code_hash = :hash")
				.param("realmId", this.acmeRealm.id())
				.param("hash", WardenOAuth2AuthorizationService.sha256Hex(deviceCode))
				.query(Integer.class)
				.single();
		assertThat(backedOffInterval).isEqualTo(12);

		// 4. Unauthenticated GET ?user_code=... redirects to login preserving SavedRequest
		MvcResult unauthRedirect = this.mockMvc.perform(get(URI.create(verificationUriComplete)))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login"))
				.andReturn();
		Cookie preLoginSession = unauthRedirect.getResponse().getCookie("SESSION");
		assertThat(preLoginSession).isNotNull();

		MvcResult loginAfterSaved = this.mockMvc.perform(post("/realms/acme/login")
						.cookie(preLoginSession)
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String postLoginTarget = loginAfterSaved.getResponse().getHeader(HttpHeaders.LOCATION);
		assertThat(postLoginTarget).contains("/realms/acme/oauth2/device_verification");
		assertThat(postLoginTarget).contains("user_code=" + userCode);
		Cookie aliceSession = loginAfterSaved.getResponse().getCookie("SESSION");
		if (aliceSession == null) {
			aliceSession = preLoginSession;
		}

		// 5. CRITICAL RFC 8628 §5.4: GET ?user_code=... MUST NOT auto-approve (even with requireConsent=false!)
		MvcResult confirmPage = this.mockMvc.perform(get(URI.create(verificationUriComplete))
						.cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme Identity")))
				.andExpect(content().string(containsString("Acme Device Footer")))
				.andExpect(content().string(containsString("Acme Smart TV")))
				.andExpect(content().string(containsString(userCode)))
				.andExpect(content().string(containsString("name=\"decision\" value=\"approve\"")))
				.andExpect(content().string(containsString("name=\"decision\" value=\"deny\"")))
				.andExpect(content().string(containsString("name=\"_csrf\"")))
				.andReturn();
		String confirmHtml = confirmPage.getResponse().getContentAsString();
		assertThat(confirmHtml.indexOf("href=\"/realms/acme/branding.css\""))
				.isGreaterThan(confirmHtml.indexOf("href=\"/css/main.css?v="));
		assertNoInlineScriptsOrStyles(confirmHtml);

		// Advance last_polled_at past backoff interval; polling MUST still return authorization_pending!
		advanceLastPolledAt(deviceCode, 60);
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("device_code", deviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("authorization_pending"));

		// 6. POST without CSRF token must be rejected
		this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.param("user_code", userCode)
						.param("decision", "approve"))
				.andExpect(status().isForbidden());

		// 7. Explicit CSRF-protected POST approval consumes user_code & emits audit event without raw codes
		MvcResult approveResult = this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("user_code", userCode)
						.param("decision", "approve"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/oauth2/device_verification?activated=true"))
				.andReturn();
		assertThat(approveResult.getResponse().getHeader(HttpHeaders.LOCATION)).isNotBlank();

		this.mockMvc.perform(get("/realms/acme/oauth2/device_verification?activated=true")
						.cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Device connected")))
				.andExpect(content().string(containsString("Acme Identity")));

		List<AuditLog> approvedLogs = this.auditLogService.findPageByRealm(
				this.acmeRealm.id(), AuditAction.DEVICE_AUTHORIZATION_APPROVED.name(), 0, 10).items();
		assertThat(approvedLogs).hasSize(1);
		AuditLog approvedLog = approvedLogs.getFirst();
		assertThat(approvedLog.actorUsername()).isEqualTo("alice");
		assertThat(approvedLog.targetId()).isEqualTo("acme-tv");
		assertThat(approvedLog.details())
				.contains("clientId=acme-tv")
				.contains("userId=" + this.alice.id())
				.contains("scopes=groups openid profile")
				.doesNotContain(deviceCode)
				.doesNotContain(userCode);

		// 8. Token poll after interval succeeds with access_token, refresh_token, and RS256 id_token
		advanceLastPolledAt(deviceCode, 60);
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("device_code", deviceCode))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> tokenBody = JSON_MAPPER.readValue(
				tokenResult.getResponse().getContentAsString(), MAP_TYPE);
		String accessToken = (String) tokenBody.get("access_token");
		String refreshToken = (String) tokenBody.get("refresh_token");
		String idToken = (String) tokenBody.get("id_token");
		assertThat(accessToken).isNotBlank();
		assertThat(refreshToken).isNotBlank();
		assertThat(idToken).isNotBlank();

		// Verify access_token claims (roles, groups, V48 permissions, V47 ClaimTemplate) & RS256 signature via JWKS
		JWKSet jwkSet = fetchJwks("acme");
		verifyJwtSignature(accessToken, jwkSet, "RS256");
		verifyJwtSignature(idToken, jwkSet, "RS256");

		Map<String, Object> accessClaims = decodeJwtPayload(accessToken);
		assertThat(accessClaims.get("iss")).isEqualTo("http://localhost/realms/acme");
		assertThat(accessClaims.get("sub")).isEqualTo(this.alice.id().toString());
		assertThat(accessClaims.get("roles")).asInstanceOf(LIST).contains("device-operator");
		assertThat(accessClaims.get("groups")).asInstanceOf(LIST).contains("homelab-ops");
		assertThat(accessClaims.get("permissions")).asInstanceOf(LIST).contains("devices:read");
		assertThat(accessClaims.get("device_tier")).isEqualTo("enterprise");

		// V48 rule: ID token must NOT carry "permissions" by default, but does carry V47 BOTH ClaimTemplate
		Map<String, Object> idClaims = decodeJwtPayload(idToken);
		assertThat(idClaims.get("iss")).isEqualTo("http://localhost/realms/acme");
		assertThat(idClaims.get("sub")).isEqualTo(this.alice.id().toString());
		assertThat(idClaims).doesNotContainKey("permissions");
		assertThat(idClaims.get("device_tier")).isEqualTo("enterprise");

		// V42 check: refresh token is recorded in oauth2_refresh_token_history as ACTIVE
		String refreshHistoryStatus = this.jdbcClient.sql(
						"SELECT status FROM oauth2_refresh_token_history "
								+ "WHERE realm_id = :realmId AND token_hash = :hash")
				.param("realmId", this.acmeRealm.id())
				.param("hash", WardenOAuth2AuthorizationService.sha256Hex(refreshToken))
				.query(String.class)
				.single();
		assertThat(refreshHistoryStatus).isEqualTo("ACTIVE");

		// 9. One-time use: replaying the redeemed device_code fails with invalid_grant
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("device_code", deviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_grant"));

		// 10. Replaying the consumed user_code on verification fails
		this.mockMvc.perform(get("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.param("user_code", userCode))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("The verification code is invalid or has expired.")));
	}

	@Test
	void edDsaSigningWorksWithDeviceFlowIdAndAccessTokens() throws Exception {
		this.jwkKeyService.rotateKey(this.acmeRealm.id(), "EdDSA");

		MvcResult deviceAuthResult = this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "acme-cli")
						.param("scope", "openid profile"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> body = JSON_MAPPER.readValue(
				deviceAuthResult.getResponse().getContentAsString(), MAP_TYPE);
		String deviceCode = (String) body.get("device_code");
		String userCode = (String) body.get("user_code");

		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);
		this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("user_code", userCode)
						.param("decision", "approve"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/oauth2/device_verification?activated=true"));

		MvcResult tokenResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("client_id", "acme-cli")
						.param("device_code", deviceCode))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> tokenBody = JSON_MAPPER.readValue(
				tokenResult.getResponse().getContentAsString(), MAP_TYPE);

		JWKSet jwkSet = fetchJwks("acme");
		verifyJwtSignature((String) tokenBody.get("access_token"), jwkSet, "EdDSA");
		verifyJwtSignature((String) tokenBody.get("id_token"), jwkSet, "EdDSA");
	}

	@Test
	void publicClientSupportsNormalizedCodeEntryApprovalAndDenial() throws Exception {
		// 1. Public client requests device authorization
		MvcResult deviceAuthResult = this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "acme-cli")
						.param("scope", "openid profile groups"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> deviceAuthBody = JSON_MAPPER.readValue(
				deviceAuthResult.getResponse().getContentAsString(), MAP_TYPE);
		String deviceCode = (String) deviceAuthBody.get("device_code");
		String userCode = (String) deviceAuthBody.get("user_code");

		// 2. Submit lowercase unhyphenated code via Step 1 form -> redirects to canonical confirmation view
		String sloppyCode = userCode.replace("-", " ").toLowerCase(Locale.ROOT);
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);
		this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("user_code", sloppyCode))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/oauth2/device_verification?user_code=" + userCode));

		// 3. Approve with explicit POST -> public client receives access_token + id_token
		this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("user_code", sloppyCode)
						.param("decision", "approve"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/oauth2/device_verification?activated=true"));

		MvcResult tokenResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("client_id", "acme-cli")
						.param("device_code", deviceCode))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> tokenBody = JSON_MAPPER.readValue(
				tokenResult.getResponse().getContentAsString(), MAP_TYPE);
		assertThat((String) tokenBody.get("id_token")).isNotBlank();
		Map<String, Object> jwtClaims = decodeJwtPayload((String) tokenBody.get("access_token"));
		assertThat(jwtClaims.get("roles")).asInstanceOf(LIST).contains("device-operator");
		assertThat(jwtClaims.get("groups")).asInstanceOf(LIST).contains("homelab-ops");

		// 4. Denial flow: explicit POST deny -> token poll returns access_denied & audit log has no raw codes
		MvcResult denyAuthResult = this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("scope", "email"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> denyBody = JSON_MAPPER.readValue(
				denyAuthResult.getResponse().getContentAsString(), MAP_TYPE);
		String denyDeviceCode = (String) denyBody.get("device_code");
		String denyUserCode = (String) denyBody.get("user_code");

		this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.with(csrf())
						.param("user_code", denyUserCode)
						.param("decision", "deny"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/oauth2/device_verification?denied=true"));

		this.mockMvc.perform(get("/realms/acme/oauth2/device_verification?denied=true")
						.cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Authorization denied")));

		List<AuditLog> deniedLogs = this.auditLogService.findPageByRealm(
				this.acmeRealm.id(), AuditAction.DEVICE_AUTHORIZATION_DENIED.name(), 0, 10).items();
		assertThat(deniedLogs).hasSize(1);
		assertThat(deniedLogs.getFirst().details())
				.doesNotContain(denyDeviceCode)
				.doesNotContain(denyUserCode);

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-tv", this.confidentialDeviceClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("device_code", denyDeviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("access_denied"));
	}

	@Test
	void expiredDisabledCrossRealmAndUnauthorizedClientsAreRejected() throws Exception {
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);

		// 1. Expired device_code returns expired_token on poll and invalid_code on verification
		MvcResult expiredAuth = this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "acme-cli")
						.param("scope", "profile"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> expiredBody = JSON_MAPPER.readValue(
				expiredAuth.getResponse().getContentAsString(), MAP_TYPE);
		String expiredDeviceCode = (String) expiredBody.get("device_code");
		String expiredUserCode = (String) expiredBody.get("user_code");

		this.jdbcClient.sql(
						"UPDATE oauth2_authorizations "
								+ "SET user_code_issued_at = :issued, user_code_expires_at = :expires, "
								+ "    device_code_issued_at = :issued, device_code_expires_at = :expires "
								+ "WHERE user_code_hash = :hash")
				.param("issued", Timestamp.from(Instant.now().minusSeconds(900)))
				.param("expires", Timestamp.from(Instant.now().minusSeconds(60)))
				.param("hash", WardenOAuth2AuthorizationService.sha256Hex(expiredUserCode))
				.update();

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("client_id", "acme-cli")
						.param("device_code", expiredDeviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("expired_token"));

		this.mockMvc.perform(get("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.param("user_code", expiredUserCode))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("The verification code is invalid or has expired.")));

		// 2. Cross-realm isolation: Globex code cannot be verified or polled on Acme
		MvcResult globexAuth = this.mockMvc.perform(post("/realms/globex/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "globex-cli")
						.param("scope", "profile"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> globexBody = JSON_MAPPER.readValue(
				globexAuth.getResponse().getContentAsString(), MAP_TYPE);
		String globexDeviceCode = (String) globexBody.get("device_code");
		String globexUserCode = (String) globexBody.get("user_code");

		this.mockMvc.perform(get("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.param("user_code", globexUserCode))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("The verification code is invalid or has expired.")));

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", DEVICE_GRANT_TYPE)
						.param("client_id", "acme-cli")
						.param("device_code", globexDeviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_grant"));

		// 3. Cross-realm user treated as unauthenticated and redirected to target realm login
		this.mockMvc.perform(get("/realms/globex/oauth2/device_verification?user_code=" + globexUserCode)
						.cookie(aliceSession))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/globex/login"));

		// 4. Disabled client cannot have its pending user_code verified
		MvcResult beforeDisableAuth = this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "acme-cli")
						.param("scope", "profile"))
				.andExpect(status().isOk())
				.andReturn();
		String beforeDisableUserCode = (String) JSON_MAPPER.readValue(
				beforeDisableAuth.getResponse().getContentAsString(), MAP_TYPE).get("user_code");
		this.clientService.setEnabled(this.acmeRealm.id(), this.publicDeviceClient.client().id(), false);

		this.mockMvc.perform(get("/realms/acme/oauth2/device_verification")
						.cookie(aliceSession)
						.param("user_code", beforeDisableUserCode))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("The verification code is invalid or has expired.")));

		// 5. Cross-realm client & clients without device_code grant rejected
		this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "globex-cli")
						.param("scope", "profile"))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error").value("invalid_client"));

		this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.with(httpBasic("acme-web-only", this.noDeviceGrantConfidentialClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("scope", "profile"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("unauthorized_client"));

		this.mockMvc.perform(post("/realms/acme/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "acme-spa-only")
						.param("scope", "profile"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("unauthorized_client"));
	}

	@Test
	void deviceVerificationSubmissionsAreRateLimited() throws Exception {
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);
		this.rateLimiter.clear();

		boolean sawTooManyRequests = false;
		for (int i = 0; i < 15; i++) {
			int status = this.mockMvc.perform(post("/realms/acme/oauth2/device_verification")
							.cookie(aliceSession)
							.with(csrf())
							.param("user_code", "BBBB-CCCC"))
					.andReturn()
					.getResponse()
					.getStatus();
			if (status == 429) {
				sawTooManyRequests = true;
				break;
			}
		}
		assertThat(sawTooManyRequests).isTrue();
	}

	@Test
	void realmExportImportRoundTripsDeviceFlowSettingsAndGrantType() {
		String json = this.realmExportService.export(this.acmeRealm.id(), RealmExportFormat.JSON);
		assertThat(json)
				.contains("\"deviceCodeTtlSeconds\"")
				.contains("480")
				.contains("\"devicePollingIntervalSeconds\"")
				.contains("7")
				.contains(DEVICE_GRANT_TYPE);

		String renamedJson = json.replace("\"slug\" : \"acme\"", "\"slug\" : \"acme-copy\"")
				.replace("\"slug\":\"acme\"", "\"slug\":\"acme-copy\"");
		this.realmImportService.importConfig(renamedJson, RealmExportFormat.JSON, RealmImportStrategy.CREATE_ONLY);

		Realm imported = this.realmService.getByName("acme-copy");
		assertThat(imported.deviceCodeTtlSeconds()).isEqualTo(480);
		assertThat(imported.devicePollingIntervalSeconds()).isEqualTo(7);
		assertThat(this.clientService.findByClientId(imported.id(), "acme-cli"))
				.get()
				.satisfies(client -> assertThat(client.grantTypes()).contains(DEVICE_GRANT_TYPE));
	}

	@Test
	void realmViewerIsBlockedFromUpdatingDeviceFlowSettings() throws Exception {
		boolean createdMaster = false;
		Realm master = this.realmService.findByName(Realm.MASTER_NAME).orElse(null);
		if (master == null) {
			master = this.realmService.create(Realm.MASTER_NAME, "Master");
			createdMaster = true;
		}
		final Realm masterRealm = master;
		User viewer = this.userService.create(masterRealm.id(), "device-viewer", "dv@master.test", "Dev", "Viewer");
		this.credentialService.setPassword(masterRealm.id(), viewer.id(), USER_PASSWORD);
		User actor = this.userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(masterRealm.id(), "test-granter", "tg@master.test", "Test", "Granter"));
		this.delegatedRealmAdminService.grant(
				this.acmeRealm.id(), viewer.id(), DelegatedAdminAccessLevel.REALM_VIEWER, actor.id());

		try {
			Cookie viewerSession = login(Realm.MASTER_NAME, "device-viewer", USER_PASSWORD);

			this.mockMvc.perform(post("/admin/realms/acme/clients/" + this.publicDeviceClient.client().id() + "/settings")
							.cookie(viewerSession)
							.with(csrf())
							.param("clientName", "Acme CLI")
							.param("grantTypes", DEVICE_GRANT_TYPE)
							.param("scopes", "openid profile")
							.param("requirePkce", "true")
							.param("accessTokenTtlSeconds", "900")
							.param("refreshTokenTtlSeconds", "86400"))
					.andExpect(status().isForbidden());

			this.mockMvc.perform(post("/admin/realms/acme/security-policy")
							.cookie(viewerSession)
							.with(csrf())
							.param("passwordMinLength", "8")
							.param("deviceCodeTtlSeconds", "300")
							.param("devicePollingIntervalSeconds", "3"))
					.andExpect(status().isForbidden());
		}
		finally {
			this.delegatedRealmAdminService.revoke(this.acmeRealm.id(), viewer.id());
			this.credentialService.deleteAllForUser(master.id(), viewer.id());
			this.userService.delete(master.id(), viewer.id());
			if ("test-granter".equals(actor.username())) {
				this.userService.delete(master.id(), actor.id());
			}
			if (createdMaster) {
				this.jdbcClient.sql("DELETE FROM realms WHERE id = :id").param("id", master.id()).update();
			}
		}
	}

	private void advanceLastPolledAt(String rawDeviceCode, long secondsAgo) {
		this.jdbcClient.sql(
						"UPDATE oauth2_authorizations SET device_last_polled_at = :ts "
								+ "WHERE realm_id = :realmId AND device_code_hash = :hash")
				.param("ts", Timestamp.from(Instant.now().minusSeconds(secondsAgo)))
				.param("realmId", this.acmeRealm.id())
				.param("hash", WardenOAuth2AuthorizationService.sha256Hex(rawDeviceCode))
				.update();
	}

	private JWKSet fetchJwks(String realmSlug) throws Exception {
		MvcResult result = this.mockMvc.perform(get("/realms/" + realmSlug + "/oauth2/jwks"))
				.andExpect(status().isOk())
				.andReturn();
		return JWKSet.parse(result.getResponse().getContentAsString());
	}

	private static void verifyJwtSignature(String compactJwt, JWKSet jwkSet, String expectedAlg) throws Exception {
		SignedJWT signedJwt = SignedJWT.parse(compactJwt);
		assertThat(signedJwt.getHeader().getAlgorithm().getName()).isEqualTo(expectedAlg);
		JWK jwk = jwkSet.getKeyByKeyId(signedJwt.getHeader().getKeyID());
		assertThat(jwk).isNotNull();
		if ("RS256".equals(expectedAlg)) {
			JWSVerifier verifier = new RSASSAVerifier(jwk.toRSAKey());
			assertThat(signedJwt.verify(verifier)).isTrue();
		}
		else if ("EdDSA".equals(expectedAlg)) {
			assertThat(Ed25519JcaSupport.verify(
					jwk.toOctetKeyPair(),
					signedJwt.getSigningInput(),
					signedJwt.getSignature().decode()
			)).isTrue();
		}
		else {
			throw new IllegalArgumentException("Unsupported alg in test: " + expectedAlg);
		}
	}

	private Cookie login(String realmSlug, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private static Map<String, Object> decodeJwtPayload(String jwt) throws Exception {
		String[] parts = jwt.split("\\.");
		assertThat(parts).hasSize(3);
		byte[] decoded = Base64.getUrlDecoder().decode(parts[1]);
		return JSON_MAPPER.readValue(new String(decoded, StandardCharsets.UTF_8), MAP_TYPE);
	}

	private static void assertNoInlineScriptsOrStyles(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_STYLE_TAG_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).isFalse();
	}

}
