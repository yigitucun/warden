package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.attackprotection.application.SecurityIpBlockService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.oauth2.infrastructure.WardenAuthorizationCodeRequestOrganizationValidatorTestHelper;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.domain.UserSession;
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
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class OAuth2SecurityChainHardeningIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String ACME_REDIRECT = "https://app.acme.test/callback";
	private static final String ACME_LOGOUT_REDIRECT = "https://app.acme.test/logged-out";
	private static final String GLOBEX_REDIRECT = "https://app.globex.test/callback";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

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
	private OrganizationService organizationService;

	@Autowired
	private UserSessionService userSessionService;

	@Autowired
	private SecurityIpBlockService ipBlockService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User acmeAlice;
	private User masterAdmin;
	private OAuth2ClientWithSecret acmeWebClient;
	private OAuth2ClientWithSecret acmeM2mClient;
	private OAuth2ClientWithSecret masterAdminM2mClient;
	private OAuth2ClientWithSecret globexWebClient;
	private OAuth2ClientWithSecret globexDeviceClient;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");

		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		this.masterAdmin = this.userService.create(
				this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin");
		this.credentialService.setPassword(this.masterRealm.id(), this.masterAdmin.id(), USER_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), this.masterAdmin.id(), adminRole.id());

		this.acmeAlice = this.userService.create(
				this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.acmeAlice.id(), USER_PASSWORD);

		User globexAdmin = this.userService.create(
				this.globexRealm.id(), "alice", "alice@globex.test", "Alice", "Globex");
		this.credentialService.setPassword(this.globexRealm.id(), globexAdmin.id(), USER_PASSWORD);

		this.acmeWebClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-web",
				new OAuth2ClientSettings(
						"Acme Web",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of(ACME_REDIRECT),
						List.of(ACME_LOGOUT_REDIRECT),
						List.of("openid", "profile", "email"),
						true,
						false,
						900,
						2_592_000
				)
		);
		this.acmeM2mClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-m2m",
				new OAuth2ClientSettings(
						"Acme M2M",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ),
						false,
						false,
						900,
						2_592_000
				)
		);
		this.masterAdminM2mClient = this.clientService.create(
				this.masterRealm.id(),
				"master-m2m",
				new OAuth2ClientSettings(
						"Master M2M",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ),
						false,
						false,
						900,
						2_592_000
				)
		);
		this.globexWebClient = this.clientService.create(
				this.globexRealm.id(),
				"globex-web",
				new OAuth2ClientSettings(
						"Globex Web",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of(GLOBEX_REDIRECT),
						List.of(),
						List.of("openid", "profile"),
						true,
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
						List.of(OAuth2ClientService.GRANT_TYPE_DEVICE_CODE),
						List.of(),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						900,
						2_592_000
				)
		);
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM security_ip_blocks").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorization_consents").update();
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jwkKeyRepository.deleteAll();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.clientService.findAllByRealm(realm.id())
						.forEach(c -> this.clientService.delete(realm.id(), c.id()));
				this.userService.findAllByRealm(realm.id()).forEach(u -> {
					this.credentialService.deleteAllForUser(realm.id(), u.id());
					this.userService.delete(realm.id(), u.id());
				});
				this.realmService.delete(realm.id());
			}
		}
		this.clientService.findAllByRealm(this.masterRealm.id())
				.forEach(c -> this.clientService.delete(this.masterRealm.id(), c.id()));
		this.userService.findAllByRealm(this.masterRealm.id()).forEach(u -> {
			this.credentialService.deleteAllForUser(this.masterRealm.id(), u.id());
			this.userService.delete(this.masterRealm.id(), u.id());
		});
		this.jdbcClient.sql("DELETE FROM user_roles").update();
		this.jdbcClient.sql("DELETE FROM roles").update();
	}

	@Test
	void crossRealmAuthorizeWithoutAndWithOrganizationParamRedirectsToTargetRealmLogin() throws Exception {
		Organization globexOrg = this.organizationService.create(this.globexRealm.id(), "globex-org", "Globex Org");
		this.organizationService.addApplication(this.globexRealm.id(), globexOrg.id(), this.globexWebClient.client().id());

		Cookie acmeSession = login("acme", "alice");
		String challenge = s256Challenge("cross-realm-pkce-verifier-0123456789abcdef0123456789");

		// 1. Cross-realm authorize WITHOUT organization param (with Accept: text/html)
		MvcResult noOrgHtml = this.mockMvc.perform(get("/realms/globex/oauth2/authorize")
						.cookie(acmeSession)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "globex-web")
						.queryParam("redirect_uri", GLOBEX_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "st-cross-1")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(noOrgHtml.getResponse().getRedirectedUrl()).isEqualTo("/realms/globex/login");

		// 2. Cross-realm authorize WITHOUT organization param (without Accept: text/html)
		MvcResult noOrgAny = this.mockMvc.perform(get("/realms/globex/oauth2/authorize")
						.cookie(acmeSession)
						.queryParam("response_type", "code")
						.queryParam("client_id", "globex-web")
						.queryParam("redirect_uri", GLOBEX_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "st-cross-2")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(noOrgAny.getResponse().getRedirectedUrl()).isEqualTo("/realms/globex/login");

		// 3. Cross-realm authorize WITH organization param
		MvcResult withOrg = this.mockMvc.perform(get("/realms/globex/oauth2/authorize")
						.cookie(acmeSession)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "globex-web")
						.queryParam("redirect_uri", GLOBEX_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("organization", "globex-org")
						.queryParam("state", "st-cross-3")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(withOrg.getResponse().getRedirectedUrl()).isEqualTo("/realms/globex/login");

		// 4. Realm A session MUST remain intact (not invalidated) and same-realm authorize still succeeds
		this.mockMvc.perform(get("/realms/acme/account").cookie(acmeSession))
				.andExpect(status().isOk());

		MvcResult sameRealm = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(acmeSession)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "st-same")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(sameRealm.getResponse().getRedirectedUrl()).startsWith(ACME_REDIRECT + "?code=");
	}

	@Test
	void validatorRejectsCrossRealmPrincipalUnconditionallyEvenWithoutOrganizationParam() {
		WardenAuthorizationCodeRequestOrganizationValidatorTestHelper.assertCrossRealmDeniedWithoutOrgParam(
				this.clientService,
				this.globexRealm,
				this.globexWebClient.client(),
				this.acmeRealm.id(),
				this.acmeAlice.id()
		);
	}

	@Test
	void crossRealmDeviceVerificationGetAndPostRedirectToTargetRealmLoginWithoutAuthorizing() throws Exception {
		// Create a valid device authorization in globex
		MvcResult deviceAuth = this.mockMvc.perform(post("/realms/globex/oauth2/device_authorization")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("client_id", "globex-cli")
						.param("scope", "profile"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> body = JSON_MAPPER.readValue(deviceAuth.getResponse().getContentAsString(), MAP_TYPE);
		String deviceCode = (String) body.get("device_code");
		String userCode = (String) body.get("user_code");

		Cookie acmeSession = login("acme", "alice");

		// GET cross-realm device_verification -> 302 /realms/globex/login
		MvcResult getRes = this.mockMvc.perform(get("/realms/globex/oauth2/device_verification")
						.cookie(acmeSession)
						.queryParam("user_code", userCode))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(getRes.getResponse().getRedirectedUrl()).isEqualTo("/realms/globex/login");

		// POST cross-realm device_verification -> 302 /realms/globex/login and device code MUST remain pending
		MvcResult postRes = this.mockMvc.perform(post("/realms/globex/oauth2/device_verification")
						.cookie(acmeSession)
						.with(csrf())
						.param("user_code", userCode))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(postRes.getResponse().getRedirectedUrl()).isEqualTo("/realms/globex/login");

		this.mockMvc.perform(post("/realms/globex/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", OAuth2ClientService.GRANT_TYPE_DEVICE_CODE)
						.param("client_id", "globex-cli")
						.param("device_code", deviceCode))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("authorization_pending"));
	}

	@Test
	void mandatoryMfaBlocksInteractiveAuthorizeButLeavesBackChannelEndpointsWorking() throws Exception {
		this.realmService.updateMfaPolicy(this.acmeRealm.id(), MfaPolicy.ALWAYS);
		Cookie aliceSession = login("acme", "alice");
		String challenge = s256Challenge("mfa-enforce-pkce-verifier-0123456789abcdef0123456789");

		// Interactive /oauth2/authorize must redirect to MFA enrollment instead of issuing a code
		MvcResult authorizeResult = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(aliceSession)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "st-mfa")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(authorizeResult.getResponse().getRedirectedUrl())
				.isEqualTo("/realms/acme/account/security?mfaRequired");

		// Back-channel endpoints MUST NOT be blocked by interactive MFA/session filters
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-m2m", this.acmeM2mClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.access_token").isNotEmpty());

		this.mockMvc.perform(get("/realms/acme/oauth2/jwks"))
				.andExpect(status().isOk());

		this.mockMvc.perform(get("/realms/acme/.well-known/openid-configuration"))
				.andExpect(status().isOk());
	}

	@Test
	void revokingSessionsDeletesSpringSessionRowsAndBlocksRevokedSessionOnAuthorize() throws Exception {
		// 1. Single session revoke deletes SPRING_SESSION row immediately
		Cookie session1 = login("acme", "alice");
		UserSession record1 = this.userSessionService.findActiveByUser(this.acmeRealm.id(), this.acmeAlice.id()).getFirst();
		assertThat(countSpringSessions(record1.sessionId())).isEqualTo(1L);

		this.userSessionService.revokeSession(this.acmeRealm.id(), record1.id());
		assertThat(countSpringSessions(record1.sessionId())).isZero();

		// 2. revokeOtherUserSessions keeps only specified session in SPRING_SESSION
		Cookie session2 = login("acme", "alice");
		Cookie session3 = login("acme", "alice");
		List<UserSession> activeBefore = this.userSessionService.findActiveByUser(this.acmeRealm.id(), this.acmeAlice.id());
		assertThat(activeBefore).hasSize(2);
		UserSession keep = activeBefore.getFirst();
		UserSession dropped = activeBefore.getLast();

		this.userSessionService.revokeOtherUserSessions(this.acmeRealm.id(), this.acmeAlice.id(), keep.sessionId());
		assertThat(countSpringSessions(keep.sessionId())).isEqualTo(1L);
		assertThat(countSpringSessions(dropped.sessionId())).isZero();

		// 3. Defense-in-depth: if user_sessions.revoked_at is set while SPRING_SESSION still exists,
		//    hitting /oauth2/authorize MUST redirect to login and never issue a code
		this.jdbcClient.sql("UPDATE user_sessions SET revoked_at = now() WHERE session_id = :sid")
				.param("sid", keep.sessionId())
				.update();
		Cookie keepCookie = new Cookie(
				"SESSION",
				Base64.getEncoder().encodeToString(keep.sessionId().getBytes(StandardCharsets.UTF_8))
		);
		String challenge = s256Challenge("revoked-session-pkce-verifier-0123456789abcdef0123");
		MvcResult revokedAuth = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(keepCookie)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "st-revoked")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(revokedAuth.getResponse().getRedirectedUrl()).isEqualTo("/realms/acme/login");

		// Ensure unused session2/session3 variables aren't warnings
		assertThat(session2).isNotNull();
		assertThat(session3).isNotNull();

		// 4. revokeAllUserSessions removes remaining SPRING_SESSION rows
		Cookie session4 = login("acme", "alice");
		assertThat(session4).isNotNull();
		UserSession record4 = this.userSessionService.findActiveByUser(this.acmeRealm.id(), this.acmeAlice.id()).getFirst();
		assertThat(countSpringSessions(record4.sessionId())).isEqualTo(1L);

		this.userSessionService.revokeAllUserSessions(this.acmeRealm.id(), this.acmeAlice.id());
		assertThat(countSpringSessions(record4.sessionId())).isZero();
	}

	@Test
	void blockedIpIsRejectedOnOAuth2TokenAndAdminApiWhileAdminUiAndUnblockedIpsSucceed() throws Exception {
		String blockedIp = "198.51.100.77";
		String allowedIp = "198.51.100.88";

		String acmeApiToken = obtainM2mToken("acme", "acme-m2m", this.acmeM2mClient.rawClientSecret());
		String masterApiToken = obtainM2mToken("master", "master-m2m", this.masterAdminM2mClient.rawClientSecret());

		this.ipBlockService.createManualBlock(
				this.acmeRealm.id(), blockedIp, "Abuse test", Instant.now().plusSeconds(600), "admin");
		this.ipBlockService.createManualBlock(
				this.masterRealm.id(), blockedIp, "Global abuse test", Instant.now().plusSeconds(600), "admin");

		// Blocked IP rejected on /realms/acme/oauth2/token
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(remoteAddr(blockedIp))
						.with(httpBasic("acme-m2m", this.acmeM2mClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(jsonPath("$.error").value("too_many_requests"));

		// Blocked IP rejected on /api/v1/realms/acme and /api/v1/realms
		this.mockMvc.perform(get("/api/v1/realms/acme")
						.with(remoteAddr(blockedIp))
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeApiToken))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.status").value(429));

		this.mockMvc.perform(get("/api/v1/realms")
						.with(remoteAddr(blockedIp))
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterApiToken))
				.andExpect(status().isTooManyRequests())
				.andExpect(header().exists(HttpHeaders.RETRY_AFTER))
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));

		// Allowed IP still succeeds on both /oauth2/token and /api/v1/**
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(remoteAddr(allowedIp))
						.with(httpBasic("acme-m2m", this.acmeM2mClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ))
				.andExpect(status().isOk());

		this.mockMvc.perform(get("/api/v1/realms/acme")
						.with(remoteAddr(allowedIp))
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeApiToken))
				.andExpect(status().isOk());

		// master admin still accesses /admin/realms/acme cleanly
		Cookie adminCookie = login("master", "admin");
		this.mockMvc.perform(get("/admin/realms/acme").cookie(adminCookie))
				.andExpect(status().isOk());
	}

	@Test
	void oidcConnectLogoutRevokesUserSessionAndDeletesSpringSession() throws Exception {
		Cookie aliceSession = login("acme", "alice");
		List<UserSession> activeBefore = this.userSessionService.findActiveByUser(this.acmeRealm.id(), this.acmeAlice.id());
		assertThat(activeBefore).hasSize(1);
		String sessionId = activeBefore.getFirst().sessionId();
		assertThat(countSpringSessions(sessionId)).isEqualTo(1L);

		// Mint an id_token via Auth Code + PKCE
		String verifier = "oidc-logout-pkce-verifier-0123456789abcdef0123456789";
		String challenge = s256Challenge(verifier);
		MvcResult authRes = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(aliceSession)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "acme-web")
						.queryParam("redirect_uri", ACME_REDIRECT)
						.queryParam("scope", "openid")
						.queryParam("state", "st-logout")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String code = UriComponentsBuilder.fromUriString(authRes.getResponse().getRedirectedUrl())
				.build().getQueryParams().getFirst("code");

		MvcResult tokenRes = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("acme-web", this.acmeWebClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", ACME_REDIRECT)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		String idToken = (String) JSON_MAPPER.readValue(tokenRes.getResponse().getContentAsString(), MAP_TYPE).get("id_token");
		assertThat(idToken).isNotBlank();

		// Perform OIDC RP-initiated logout
		MvcResult logoutRes = this.mockMvc.perform(get("/realms/acme/connect/logout")
						.cookie(aliceSession)
						.queryParam("id_token_hint", idToken)
						.queryParam("post_logout_redirect_uri", ACME_LOGOUT_REDIRECT))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(logoutRes.getResponse().getRedirectedUrl()).isEqualTo(ACME_LOGOUT_REDIRECT);

		assertThat(this.userSessionService.findActiveByUser(this.acmeRealm.id(), this.acmeAlice.id())).isEmpty();
		assertThat(this.userSessionService.isRevoked(sessionId)).isTrue();
		assertThat(countSpringSessions(sessionId)).isZero();
	}

	private long countSpringSessions(String sessionId) {
		return this.jdbcClient.sql("SELECT COUNT(*) FROM SPRING_SESSION WHERE SESSION_ID = :sid")
				.param("sid", sessionId)
				.query(Long.class)
				.single();
	}

	private String obtainM2mToken(String realmSlug, String clientId, String secret) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/oauth2/token")
						.with(httpBasic(clientId, secret))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ))
				.andExpect(status().isOk())
				.andReturn();
		return (String) JSON_MAPPER.readValue(result.getResponse().getContentAsString(), MAP_TYPE).get("access_token");
	}

	private Cookie login(String realmSlug, String username) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie cookie = result.getResponse().getCookie("SESSION");
		assertThat(cookie).isNotNull();
		return cookie;
	}

	private static String s256Challenge(String verifier) throws Exception {
		byte[] digest = MessageDigest.getInstance("SHA-256")
				.digest(verifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
	}

	private static RequestPostProcessor remoteAddr(String ip) {
		return request -> {
			request.setRemoteAddr(ip);
			return request;
		};
	}

}
