package com.yigitucun.warden.organization;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import jakarta.servlet.http.Cookie;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class OrganizationOAuth2IntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://app.acme.test/callback";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private GroupService groupService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private Realm otherRealm;
	private User alice;
	private User bob;
	private OAuth2ClientWithSecret individualClient;
	private OAuth2ClientWithSecret bothClient;
	private OAuth2ClientWithSecret businessClient;
	private OAuth2ClientWithSecret m2mClient;
	private UUID acmeOrgId;
	private UUID otherRealmOrgId;

	@BeforeEach
	void setUp() {
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		this.acmeRealm = this.realmService.create("org-acme-" + suffix, "Acme Realm");
		this.otherRealm = this.realmService.create("org-other-" + suffix, "Other Realm");

		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), USER_PASSWORD);
		this.bob = this.userService.create(this.acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		this.credentialService.setPassword(this.acmeRealm.id(), this.bob.id(), USER_PASSWORD);

		this.individualClient = createWebClient(this.acmeRealm.id(), "ind-client", "INDIVIDUALS");
		this.bothClient = createWebClient(this.acmeRealm.id(), "both-client", "BOTH");
		this.businessClient = createWebClient(this.acmeRealm.id(), "biz-client", "BUSINESS_USERS");
		this.m2mClient = this.clientService.create(
				this.acmeRealm.id(),
				"m2m-client",
				new OAuth2ClientSettings(
						"M2M Client",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(), List.of(), List.of("api.read"),
						false, false, 900, 3600
				)
		);

		this.acmeOrgId = insertOrganization(
				this.acmeRealm.id(), "org_Acme" + suffix + "0001", "acme-org", "Acme Org",
				"#2563eb", "#f8fafc");
		this.otherRealmOrgId = insertOrganization(
				this.otherRealm.id(), "org_Othr" + suffix + "0001", "other-org", "Other Org",
				null, null);

		// Allow both & business apps on acmeOrg
		allowApp(this.acmeRealm.id(), this.acmeOrgId, this.bothClient.client().id());
		allowApp(this.acmeRealm.id(), this.acmeOrgId, this.businessClient.client().id());

		// Direct org role + group-linked org role for alice
		UUID directRoleId = insertOrgRole(this.acmeRealm.id(), this.acmeOrgId, "org-owner");
		UUID groupRoleId = insertOrgRole(this.acmeRealm.id(), this.acmeOrgId, "org-editor");
		insertOrgMember(this.acmeRealm.id(), this.acmeOrgId, this.alice.id());
		assignOrgMemberRole(this.acmeRealm.id(), this.acmeOrgId, this.alice.id(), directRoleId);

		Group engGroup = this.groupService.create(this.acmeRealm.id(), "engineering", "Engineering");
		this.groupService.addMember(this.acmeRealm.id(), engGroup.id(), this.alice.id());
		linkOrgGroup(this.acmeRealm.id(), this.acmeOrgId, engGroup.id());
		assignOrgGroupRole(this.acmeRealm.id(), this.acmeOrgId, engGroup.id(), groupRoleId);
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : List.of(this.acmeRealm, this.otherRealm)) {
			if (realm == null) {
				continue;
			}
			this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :realmId").param("realmId", realm.id()).update();
			this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :realmId").param("realmId", realm.id()).update();
			this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :realmId").param("realmId", realm.id()).update();
			this.jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :realmId").param("realmId", realm.id()).update();
			this.jdbcClient.sql("DELETE FROM groups WHERE realm_id = :realmId").param("realmId", realm.id()).update();
			this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :realmId").param("realmId", realm.id()).update();
			this.userService.findAllByRealm(realm.id())
					.forEach(user -> this.userService.delete(realm.id(), user.id()));
			this.realmService.delete(realm.id());
		}
	}

	@Test
	void oidcDiscoveryAdvertisesOrganizationClaims() throws Exception {
		MvcResult result = this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/.well-known/openid-configuration"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> metadata = JSON_MAPPER.readValue(result.getResponse().getContentAsString(), MAP_TYPE);
		@SuppressWarnings("unchecked")
		List<String> claimsSupported = (List<String>) metadata.get("claims_supported");
		assertThat(claimsSupported).contains("org_id", "org_name", "org_roles");
	}

	@Test
	void individualsClientRejectsOrganizationParameter() throws Exception {
		Cookie session = loginAs(this.alice.username(), USER_PASSWORD);
		String challenge = codeChallenge("verifier-ind-123456789012345678901234567890");
		MvcResult authResult = this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
								.cookie(session)
								.accept(MediaType.TEXT_HTML)
								.queryParam("response_type", "code")
								.queryParam("client_id", this.individualClient.client().clientId())
								.queryParam("redirect_uri", REDIRECT_URI)
								.queryParam("scope", "openid")
								.queryParam("code_challenge", challenge)
								.queryParam("code_challenge_method", "S256")
								.queryParam("organization", "acme-org"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(authResult.getResponse().getRedirectedUrl()).contains("error=invalid_request");
	}

	@Test
	void bothClientIssuesOrgClaimsOnAccessIdAndUserInfoAndPersonalLoginOmitsThem() throws Exception {
		Cookie session = loginAs(this.alice.username(), USER_PASSWORD);
		String orgPublicId = fetchOrgPublicId(this.acmeOrgId);

		// 1. Personal login (no organization param) -> NO org_* claims
		Map<String, Object> personalTokens = runAuthCodeFlow(session, this.bothClient, null, "openid profile");
		JWTClaimsSet personalAccess = SignedJWT.parse((String) personalTokens.get("access_token")).getJWTClaimsSet();
		assertThat(personalAccess.getClaims()).doesNotContainKeys("org_id", "org_name", "org_roles");

		// 2. Org login with slug -> org_id, org_name, org_roles on Access Token, ID Token, and UserInfo
		Map<String, Object> orgTokens = runAuthCodeFlow(session, this.bothClient, "acme-org", "openid profile");
		String accessToken = (String) orgTokens.get("access_token");
		JWTClaimsSet accessClaims = SignedJWT.parse(accessToken).getJWTClaimsSet();
		JWTClaimsSet idClaims = SignedJWT.parse((String) orgTokens.get("id_token")).getJWTClaimsSet();

		assertThat(accessClaims.getStringClaim("org_id")).isEqualTo(orgPublicId);
		assertThat(accessClaims.getStringClaim("org_name")).isEqualTo("acme-org");
		assertThat(accessClaims.getStringListClaim("org_roles")).containsExactlyInAnyOrder("org-owner", "org-editor");

		assertThat(idClaims.getStringClaim("org_id")).isEqualTo(orgPublicId);
		assertThat(idClaims.getStringClaim("org_name")).isEqualTo("acme-org");
		assertThat(idClaims.getStringListClaim("org_roles")).containsExactlyInAnyOrder("org-owner", "org-editor");

		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/userinfo")
						.header("Authorization", "Bearer " + accessToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.org_id").value(orgPublicId))
				.andExpect(jsonPath("$.org_name").value("acme-org"))
				.andExpect(jsonPath("$.org_roles").isArray());
	}

	@Test
	void businessClientRedirectsToDiscoveryBridgesSessionAndRefreshTokenRevokesOnRemoval() throws Exception {
		Cookie session = loginAs(this.alice.username(), USER_PASSWORD);
		String verifier = "verifier-biz-1234567890123456789012345678901234567890";
		String challenge = codeChallenge(verifier);
		String orgPublicId = fetchOrgPublicId(this.acmeOrgId);

		// Authenticated hit without org context -> redirects to discovery
		MvcResult initialAuthorize = this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
								.cookie(session)
								.accept(MediaType.TEXT_HTML)
								.queryParam("response_type", "code")
								.queryParam("client_id", this.businessClient.client().clientId())
								.queryParam("redirect_uri", REDIRECT_URI)
								.queryParam("scope", "openid")
								.queryParam("code_challenge", challenge)
								.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(initialAuthorize.getResponse().getRedirectedUrl())
				.endsWith("/realms/" + this.acmeRealm.name() + "/login/organization");

		// Select org via POST -> redirects back to saved /oauth2/authorize URL
		MvcResult discoveryPost = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login/organization")
								.cookie(session)
								.with(csrf())
								.param("identifier", "acme-org"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String backToAuthorize = discoveryPost.getResponse().getRedirectedUrl();
		assertThat(backToAuthorize).contains("/oauth2/authorize");

		// Follow back to /oauth2/authorize -> filter injects pending org -> issues code
		MvcResult codeRedirect = this.mockMvc.perform(get(URI.create(backToAuthorize))
						.cookie(session)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String code = extractQueryParam(codeRedirect.getResponse().getRedirectedUrl(), "code");
		assertThat(code).isNotBlank();

		// Exchange code for tokens
		Map<String, Object> tokens = exchangeCode(this.businessClient, code, verifier);
		String refreshToken = (String) tokens.get("refresh_token");
		assertThat(refreshToken).isNotBlank();
		JWTClaimsSet accessClaims = SignedJWT.parse((String) tokens.get("access_token")).getJWTClaimsSet();
		assertThat(accessClaims.getStringClaim("org_id")).isEqualTo(orgPublicId);

		// Remove alice from org (both direct membership & group link) -> refresh token MUST fail with access_denied
		this.jdbcClient.sql("DELETE FROM organization_members WHERE organization_id = :orgId AND user_id = :userId")
				.param("orgId", this.acmeOrgId)
				.param("userId", this.alice.id())
				.update();
		this.jdbcClient.sql("DELETE FROM organization_groups WHERE organization_id = :orgId")
				.param("orgId", this.acmeOrgId)
				.update();

		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/oauth2/token")
						.with(httpBasic(
								this.businessClient.client().clientId(),
								this.businessClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refreshToken))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("access_denied"));
	}

	@Test
	void nonMemberAndCrossRealmOrgAreRejected() throws Exception {
		Cookie bobSession = loginAs(this.bob.username(), USER_PASSWORD);
		String challenge = codeChallenge("verifier-bob-123456789012345678901234567890");

		// Bob is not a member of acme-org
		MvcResult nonMember = this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
								.cookie(bobSession)
								.accept(MediaType.TEXT_HTML)
								.queryParam("response_type", "code")
								.queryParam("client_id", this.businessClient.client().clientId())
								.queryParam("redirect_uri", REDIRECT_URI)
								.queryParam("scope", "openid")
								.queryParam("code_challenge", challenge)
								.queryParam("code_challenge_method", "S256")
								.queryParam("organization", "acme-org"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(nonMember.getResponse().getRedirectedUrl()).contains("error=access_denied");

		// Org from other realm cannot be used in acme realm
		Cookie aliceSession = loginAs(this.alice.username(), USER_PASSWORD);
		String otherPublicId = fetchOrgPublicId(this.otherRealmOrgId);
		MvcResult crossRealm = this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
								.cookie(aliceSession)
								.accept(MediaType.TEXT_HTML)
								.queryParam("response_type", "code")
								.queryParam("client_id", this.businessClient.client().clientId())
								.queryParam("redirect_uri", REDIRECT_URI)
								.queryParam("scope", "openid")
								.queryParam("code_challenge", challenge)
								.queryParam("code_challenge_method", "S256")
								.queryParam("organization", otherPublicId))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(crossRealm.getResponse().getRedirectedUrl()).contains("error=invalid_request");
	}

	@Test
	void m2mClientCredentialsEnforcesOrgAuthorizationAndEmitsOrgClaimsWithoutOrgRoles() throws Exception {
		String orgPublicId = fetchOrgPublicId(this.acmeOrgId);

		// Unauthorized initially -> access_denied
		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/oauth2/token")
						.with(httpBasic(this.m2mClient.client().clientId(), this.m2mClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read")
						.param("organization", "acme-org"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("access_denied"));

		// Authorize M2M client for acme-org
		this.jdbcClient.sql("""
				INSERT INTO organization_m2m_access (realm_id, organization_id, registered_client_id, created_at)
				VALUES (:realmId, :orgId, :clientId, :now)
				""")
				.param("realmId", this.acmeRealm.id())
				.param("orgId", this.acmeOrgId)
				.param("clientId", this.m2mClient.client().id())
				.param("now", java.sql.Timestamp.from(Instant.now()))
				.update();

		MvcResult tokenResult = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/oauth2/token")
						.with(httpBasic(this.m2mClient.client().clientId(), this.m2mClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read")
						.param("organization", "acme-org"))
				.andExpect(status().isOk())
				.andReturn();

		Map<String, Object> body = JSON_MAPPER.readValue(tokenResult.getResponse().getContentAsString(), MAP_TYPE);
		JWTClaimsSet claims = SignedJWT.parse((String) body.get("access_token")).getJWTClaimsSet();
		assertThat(claims.getStringClaim("org_id")).isEqualTo(orgPublicId);
		assertThat(claims.getStringClaim("org_name")).isEqualTo("acme-org");
		assertThat(claims.getClaims()).doesNotContainKey("org_roles");

		// Cross-realm org on M2M rejected with invalid_request
		String otherPublicId = fetchOrgPublicId(this.otherRealmOrgId);
		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/oauth2/token")
						.with(httpBasic(this.m2mClient.client().clientId(), this.m2mClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "api.read")
						.param("organization", otherPublicId))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_request"));
	}

	@Test
	void organizationBrandingCssReturnsStyledCssWithEtagAndIsolatesCrossRealm() throws Exception {
		String orgPublicId = fetchOrgPublicId(this.acmeOrgId);
		String otherPublicId = fetchOrgPublicId(this.otherRealmOrgId);

		MvcResult cssResult = this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/organizations/" + orgPublicId + "/branding.css"))
				.andExpect(status().isOk())
				.andReturn();
		assertThat(cssResult.getResponse().getContentAsString()).contains("--primary: #2563eb;");
		String etag = cssResult.getResponse().getHeader("ETag");
		assertThat(etag).isNotBlank();

		this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/organizations/" + orgPublicId + "/branding.css")
								.header("If-None-Match", etag))
				.andExpect(status().isNotModified());

		this.mockMvc.perform(
						get("/realms/" + this.acmeRealm.name() + "/organizations/" + otherPublicId + "/branding.css"))
				.andExpect(status().isNotFound());
	}

	private OAuth2ClientWithSecret createWebClient(UUID realmId, String clientId, String loginExperience) {
		OAuth2ClientWithSecret created = this.clientService.create(
				realmId,
				clientId,
				new OAuth2ClientSettings(
						clientId,
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(
								OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
								OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
						),
						List.of(REDIRECT_URI), List.of(), List.of("openid", "profile"),
						true, false, 900, 3600
				)
		);
		this.jdbcClient.sql("UPDATE oauth2_clients SET login_experience = :exp WHERE id = :id")
				.param("exp", loginExperience)
				.param("id", created.client().id())
				.update();
		this.clientService.clearCache();
		return created;
	}

	private Cookie loginAs(String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(
						post("/realms/" + this.acmeRealm.name() + "/login")
								.with(csrf())
								.param("username", username)
								.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(result.getResponse().getRedirectedUrl()).doesNotContain("error");
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private Map<String, Object> runAuthCodeFlow(
			Cookie session,
			OAuth2ClientWithSecret client,
			String organization,
			String scope
	) throws Exception {
		String verifier = "verifier-" + UUID.randomUUID() + "-" + UUID.randomUUID();
		String challenge = codeChallenge(verifier);
		var req = get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
				.cookie(session)
				.accept(MediaType.TEXT_HTML)
				.queryParam("response_type", "code")
				.queryParam("client_id", client.client().clientId())
				.queryParam("redirect_uri", REDIRECT_URI)
				.queryParam("scope", scope)
				.queryParam("code_challenge", challenge)
				.queryParam("code_challenge_method", "S256");
		if (organization != null) {
			req.queryParam("organization", organization);
		}
		MvcResult authResult = this.mockMvc.perform(req)
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String code = extractQueryParam(authResult.getResponse().getRedirectedUrl(), "code");
		assertThat(code).isNotBlank();
		return exchangeCode(client, code, verifier);
	}

	private Map<String, Object> exchangeCode(
			OAuth2ClientWithSecret client,
			String code,
			String verifier
	) throws Exception {
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/oauth2/token")
						.with(httpBasic(client.client().clientId(), client.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readValue(tokenResult.getResponse().getContentAsString(), MAP_TYPE);
	}

	private UUID insertOrganization(
			UUID realmId,
			String publicId,
			String name,
			String displayName,
			String primaryColor,
			String pageBgColor
	) {
		UUID id = UUID.randomUUID();
		var now = java.sql.Timestamp.from(Instant.now());
		this.jdbcClient.sql("""
				INSERT INTO organizations (
					id, public_id, realm_id, name, display_name, primary_color, page_background_color,
					third_party_access_policy, per_app_access_enabled, created_at, updated_at
				) VALUES (
					:id, :publicId, :realmId, :name, :displayName, :primaryColor, :pageBgColor,
					'BLOCK', TRUE, :now, :now
				)
				""")
				.param("id", id)
				.param("publicId", publicId)
				.param("realmId", realmId)
				.param("name", name)
				.param("displayName", displayName)
				.param("primaryColor", primaryColor)
				.param("pageBgColor", pageBgColor)
				.param("now", now)
				.update();
		return id;
	}

	private String fetchOrgPublicId(UUID orgId) {
		return this.jdbcClient.sql("SELECT public_id FROM organizations WHERE id = :id")
				.param("id", orgId)
				.query(String.class)
				.single();
	}

	private void allowApp(UUID realmId, UUID orgId, UUID clientId) {
		this.jdbcClient.sql("""
				INSERT INTO organization_applications (realm_id, organization_id, registered_client_id, created_at)
				VALUES (:realmId, :orgId, :clientId, :now)
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("clientId", clientId)
				.param("now", java.sql.Timestamp.from(Instant.now()))
				.update();
	}

	private UUID insertOrgRole(UUID realmId, UUID orgId, String name) {
		UUID id = UUID.randomUUID();
		var now = java.sql.Timestamp.from(Instant.now());
		this.jdbcClient.sql("""
				INSERT INTO organization_roles (id, realm_id, organization_id, name, created_at, updated_at)
				VALUES (:id, :realmId, :orgId, :name, :now, :now)
				""")
				.param("id", id)
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("name", name)
				.param("now", now)
				.update();
		return id;
	}

	private void insertOrgMember(UUID realmId, UUID orgId, UUID userId) {
		this.jdbcClient.sql("""
				INSERT INTO organization_members (realm_id, organization_id, user_id, created_at)
				VALUES (:realmId, :orgId, :userId, :now)
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.param("now", java.sql.Timestamp.from(Instant.now()))
				.update();
	}

	private void assignOrgMemberRole(UUID realmId, UUID orgId, UUID userId, UUID roleId) {
		this.jdbcClient.sql("""
				INSERT INTO organization_member_roles (realm_id, organization_id, user_id, role_id, assigned_at)
				VALUES (:realmId, :orgId, :userId, :roleId, :now)
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("userId", userId)
				.param("roleId", roleId)
				.param("now", java.sql.Timestamp.from(Instant.now()))
				.update();
	}

	private void linkOrgGroup(UUID realmId, UUID orgId, UUID groupId) {
		this.jdbcClient.sql("""
				INSERT INTO organization_groups (realm_id, organization_id, group_id, created_at)
				VALUES (:realmId, :orgId, :groupId, :now)
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("groupId", groupId)
				.param("now", java.sql.Timestamp.from(Instant.now()))
				.update();
	}

	private void assignOrgGroupRole(UUID realmId, UUID orgId, UUID groupId, UUID roleId) {
		this.jdbcClient.sql("""
				INSERT INTO organization_group_roles (realm_id, organization_id, group_id, role_id, assigned_at)
				VALUES (:realmId, :orgId, :groupId, :roleId, :now)
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("groupId", groupId)
				.param("roleId", roleId)
				.param("now", java.sql.Timestamp.from(Instant.now()))
				.update();
	}

	private static String codeChallenge(String verifier) throws Exception {
		byte[] digest = MessageDigest.getInstance("SHA-256")
				.digest(verifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
	}

	private static String extractQueryParam(String url, String name) {
		String val = UriComponentsBuilder.fromUri(URI.create(url)).build().getQueryParams().getFirst(name);
		return val == null ? null : URLDecoder.decode(val, StandardCharsets.UTF_8);
	}

}
