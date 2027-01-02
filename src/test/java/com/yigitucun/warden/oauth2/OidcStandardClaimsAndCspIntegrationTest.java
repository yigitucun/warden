package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.client.domain.OAuth2ApplicationType;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationRole;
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
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class OidcStandardClaimsAndCspIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "correct-horse-battery-staple";
	private static final String WEB_REDIRECT = "https://client.example/callback";
	private static final String NATIVE_REDIRECT = "myapp://callback";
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
	private OrganizationService organizationService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private User alice;
	private User blankNameUser;
	private Organization acmeOrg;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.userService.unlock(this.masterRealm.id(), admin.id());
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.alice = this.userService.setEmailVerified(this.acmeRealm.id(), this.alice.id(), true);
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), PASSWORD);

		this.blankNameUser = this.userService.create(this.acmeRealm.id(), "noname", "noname@acme.test", "", "");
		this.credentialService.setPassword(this.acmeRealm.id(), this.blankNameUser.id(), PASSWORD);

		var client = this.clientService.create(
				this.acmeRealm.id(),
				"oidc-web",
				new OAuth2ClientSettings(
						"OIDC Web",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of(WEB_REDIRECT, NATIVE_REDIRECT),
						List.of(),
						List.of("openid", "email", "profile"),
						true,
						false,
						false,
						900,
						3600,
						OAuth2ApplicationType.SPA,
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
						ClientLoginExperience.BOTH,
						false,
						false
				)
		).client();

		this.clientService.create(
				this.acmeRealm.id(),
				"consent-web",
				new OAuth2ClientSettings(
						"Consent Web",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of(WEB_REDIRECT, NATIVE_REDIRECT),
						List.of(),
						List.of("openid", "email", "profile"),
						true,
						true,
						900,
						3600
				)
		);

		this.acmeOrg = this.organizationService.create(this.acmeRealm.id(), "acme-org", "Acme Org");
		OrganizationRole ownerRole = this.organizationService.createRole(
				this.acmeRealm.id(), this.acmeOrg.id(), "org-owner", "Org Owner");
		this.organizationService.addMember(this.acmeRealm.id(), this.acmeOrg.id(), this.alice.id(), List.of(ownerRole.id()));
		this.organizationService.addApplication(this.acmeRealm.id(), this.acmeOrg.id(), client.id());
	}

	@AfterEach
	void tearDown() {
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
		this.userService.findAllByRealm(this.masterRealm.id()).forEach(u -> {
			this.credentialService.deleteAllForUser(this.masterRealm.id(), u.id());
			this.userService.delete(this.masterRealm.id(), u.id());
		});
		this.jdbcClient.sql("DELETE FROM user_roles").update();
		this.jdbcClient.sql("DELETE FROM roles").update();
	}

	@Test
	void discoveryAndTokensAndUserInfoEmitStrictlyScopedStandardOidcClaimsAndPreserveOrgClaims() throws Exception {
		// Discovery advertises standard email/profile claims
		this.mockMvc.perform(get("/realms/acme/.well-known/openid-configuration"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.claims_supported", hasItems(
						"sub", "email", "email_verified", "name", "given_name", "family_name", "preferred_username"
				)));

		Cookie aliceSession = login("acme", "alice");

		// 1. openid email profile + organization -> emits email, profile, AND org claims (new realm defaults to UUID sub)
		JsonNode fullTokens = performPkceFlow(aliceSession, "oidc-web", WEB_REDIRECT, "openid email profile", "acme-org");
		String fullAccess = fullTokens.get("access_token").asString();
		JWTClaimsSet fullId = SignedJWT.parse(fullTokens.get("id_token").asString()).getJWTClaimsSet();
		JWTClaimsSet fullAt = SignedJWT.parse(fullAccess).getJWTClaimsSet();

		for (JWTClaimsSet claims : List.of(fullId, fullAt)) {
			assertThat(claims.getSubject()).isEqualTo(this.alice.id().toString());
			assertThat(claims.getStringClaim("email")).isEqualTo("alice@acme.test");
			assertThat(claims.getBooleanClaim("email_verified")).isTrue();
			assertThat(claims.getStringClaim("name")).isEqualTo("Alice Smith");
			assertThat(claims.getStringClaim("given_name")).isEqualTo("Alice");
			assertThat(claims.getStringClaim("family_name")).isEqualTo("Smith");
			assertThat(claims.getStringClaim("preferred_username")).isEqualTo("alice");
			assertThat(claims.getStringClaim("org_id")).isEqualTo(this.acmeOrg.publicId());
			assertThat(claims.getStringClaim("org_name")).isEqualTo("acme-org");
			assertThat(claims.getStringListClaim("org_roles")).containsExactly("org-owner");
		}

		JsonNode fullUserInfo = JSON_MAPPER.readTree(this.mockMvc.perform(get("/realms/acme/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + fullAccess))
				.andExpect(status().isOk())
				.andReturn().getResponse().getContentAsString());
		assertThat(fullUserInfo.get("sub").asString()).isEqualTo(this.alice.id().toString());
		assertThat(fullUserInfo.get("email").asString()).isEqualTo("alice@acme.test");
		assertThat(fullUserInfo.get("email_verified").asBoolean()).isTrue();
		assertThat(fullUserInfo.get("name").asString()).isEqualTo("Alice Smith");
		assertThat(fullUserInfo.get("given_name").asString()).isEqualTo("Alice");
		assertThat(fullUserInfo.get("family_name").asString()).isEqualTo("Smith");
		assertThat(fullUserInfo.get("preferred_username").asString()).isEqualTo("alice");
		assertThat(fullUserInfo.get("org_id").asString()).isEqualTo(this.acmeOrg.publicId());

		// 2. openid ONLY -> MUST omit email & profile claims
		JsonNode minimalTokens = performPkceFlow(aliceSession, "oidc-web", WEB_REDIRECT, "openid", null);
		String minimalAccess = minimalTokens.get("access_token").asString();
		JWTClaimsSet minId = SignedJWT.parse(minimalTokens.get("id_token").asString()).getJWTClaimsSet();
		JWTClaimsSet minAt = SignedJWT.parse(minimalAccess).getJWTClaimsSet();

		for (JWTClaimsSet claims : List.of(minId, minAt)) {
			assertThat(claims.getClaims()).doesNotContainKeys(
					"email", "email_verified", "name", "given_name", "family_name", "preferred_username"
			);
		}
		JsonNode minUserInfo = JSON_MAPPER.readTree(this.mockMvc.perform(get("/realms/acme/userinfo")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + minimalAccess))
				.andExpect(status().isOk())
				.andReturn().getResponse().getContentAsString());
		assertThat(minUserInfo.has("email")).isFalse();
		assertThat(minUserInfo.has("email_verified")).isFalse();
		assertThat(minUserInfo.has("name")).isFalse();
		assertThat(minUserInfo.has("given_name")).isFalse();
		assertThat(minUserInfo.has("family_name")).isFalse();
		assertThat(minUserInfo.has("preferred_username")).isFalse();

		// 3. openid email ONLY -> emits email & email_verified, omits profile claims
		JsonNode emailOnly = performPkceFlow(aliceSession, "oidc-web", WEB_REDIRECT, "openid email", null);
		JWTClaimsSet emailId = SignedJWT.parse(emailOnly.get("id_token").asString()).getJWTClaimsSet();
		assertThat(emailId.getStringClaim("email")).isEqualTo("alice@acme.test");
		assertThat(emailId.getBooleanClaim("email_verified")).isTrue();
		assertThat(emailId.getClaims()).doesNotContainKeys("name", "given_name", "family_name", "preferred_username");

		// 4. openid profile ONLY with blank first/last name -> name falls back to username
		Cookie noNameSession = login("acme", "noname");
		JsonNode profileOnly = performPkceFlow(noNameSession, "oidc-web", WEB_REDIRECT, "openid profile", null);
		JWTClaimsSet profileId = SignedJWT.parse(profileOnly.get("id_token").asString()).getJWTClaimsSet();
		assertThat(profileId.getStringClaim("name")).isEqualTo("noname");
		assertThat(profileId.getStringClaim("preferred_username")).isEqualTo("noname");
		assertThat(profileId.getClaims()).doesNotContainKeys("given_name", "family_name", "email", "email_verified");
	}

	@Test
	void cspKeepsFormActionSelfOnAdminAndAccountButOmitsItOnOAuth2RedirectFlowsWithBaselineHeaders() throws Exception {
		Cookie adminCookie = login("master", "admin");
		Cookie aliceCookie = login("acme", "alice");

		// Admin UI and Account Security keep strict form-action 'self'
		this.mockMvc.perform(get("/admin").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("form-action 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")));

		this.mockMvc.perform(get("/realms/acme/account/security").cookie(aliceCookie))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", containsString("form-action 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")));

		// Account linking and HRD flows omit form-action 'self' while keeping baseline directives
		this.mockMvc.perform(get("/realms/acme/account").cookie(aliceCookie))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", not(containsString("form-action"))))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("object-src 'none'")))
				.andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")));

		this.mockMvc.perform(post("/realms/acme/account/identities/" + UUID.randomUUID() + "/link")
						.cookie(aliceCookie)
						.with(csrf()))
				.andExpect(header().string("Content-Security-Policy", not(containsString("form-action"))))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("object-src 'none'")))
				.andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")));

		this.mockMvc.perform(post("/realms/acme/login/discover")
						.with(csrf())
						.param("identifier", "alice@acme.test"))
				.andExpect(header().string("Content-Security-Policy", not(containsString("form-action"))))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("object-src 'none'")))
				.andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")));

		// Login page omits form-action 'self' while keeping strict script/object/base-uri/frame-ancestors
		this.mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", not(containsString("form-action"))))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("object-src 'none'")))
				.andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")));

		// Consent page (and authorize POST redirect to cross-origin & native schemes) omit form-action 'self'
		String challenge = s256Challenge("csp-verifier-0123456789abcdef0123456789abcdef");
		MvcResult consentRedirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(aliceCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", "consent-web")
						.queryParam("redirect_uri", WEB_REDIRECT)
						.queryParam("scope", "openid profile")
						.queryParam("state", "st-csp")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andExpect(header().string("Content-Security-Policy", not(containsString("form-action"))))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("X-Frame-Options", "DENY"))
				.andReturn();

		URI consentUri = URI.create(consentRedirect.getResponse().getRedirectedUrl());
		this.mockMvc.perform(get(consentUri).cookie(aliceCookie))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", not(containsString("form-action"))))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")));

		String serverState = URLDecoder.decode(
				UriComponentsBuilder.fromUri(consentUri).build().getQueryParams().getFirst("state"),
				StandardCharsets.UTF_8);
		this.mockMvc.perform(post("/realms/acme/oauth2/authorize")
						.cookie(aliceCookie)
						.with(csrf())
						.param("client_id", "consent-web")
						.param("state", serverState)
						.param("scope", "profile"))
				.andExpect(status().is3xxRedirection())
				.andExpect(header().string("Location", containsString(WEB_REDIRECT)))
				.andExpect(header().string("Content-Security-Policy", not(containsString("form-action"))))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("Referrer-Policy", "no-referrer"));

		// Native custom-scheme redirect (myapp://callback) also omits form-action 'self' with baseline headers
		String nativeChallenge = s256Challenge("csp-native-verifier-0123456789abcdef0123456789");
		MvcResult nativeConsentRedirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(aliceCookie)
						.queryParam("response_type", "code")
						.queryParam("client_id", "consent-web")
						.queryParam("redirect_uri", NATIVE_REDIRECT)
						.queryParam("scope", "openid email")
						.queryParam("state", "st-native-csp")
						.queryParam("code_challenge", nativeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andExpect(header().string("Content-Security-Policy", not(containsString("form-action"))))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("Referrer-Policy", "no-referrer"))
				.andExpect(header().string("X-Frame-Options", "DENY"))
				.andReturn();

		URI nativeConsentUri = URI.create(nativeConsentRedirect.getResponse().getRedirectedUrl());
		this.mockMvc.perform(get(nativeConsentUri).cookie(aliceCookie))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy", not(containsString("form-action"))))
				.andExpect(header().string("Content-Security-Policy", containsString("script-src 'self'")))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("X-Frame-Options", "DENY"));

		String nativeServerState = URLDecoder.decode(
				UriComponentsBuilder.fromUri(nativeConsentUri).build().getQueryParams().getFirst("state"),
				StandardCharsets.UTF_8);
		this.mockMvc.perform(post("/realms/acme/oauth2/authorize")
						.cookie(aliceCookie)
						.with(csrf())
						.param("client_id", "consent-web")
						.param("state", nativeServerState)
						.param("scope", "email"))
				.andExpect(status().is3xxRedirection())
				.andExpect(header().string("Location", containsString(NATIVE_REDIRECT)))
				.andExpect(header().string("Content-Security-Policy", not(containsString("form-action"))))
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("Referrer-Policy", "no-referrer"));

		// Discovery & JWKS have baseline security headers
		for (String path : List.of("/realms/acme/.well-known/openid-configuration", "/realms/acme/oauth2/jwks")) {
			this.mockMvc.perform(get(path))
					.andExpect(status().isOk())
					.andExpect(header().string("X-Content-Type-Options", "nosniff"))
					.andExpect(header().string("Referrer-Policy", "no-referrer"))
					.andExpect(header().string("X-Frame-Options", "DENY"))
					.andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")));
		}
	}

	private JsonNode performPkceFlow(
			Cookie session,
			String clientId,
			String redirectUri,
			String scope,
			String organization
	) throws Exception {
		String verifier = "oidc-claims-verifier-" + UUID.randomUUID() + "-padding-123456";
		String challenge = s256Challenge(verifier);
		var req = get("/realms/acme/oauth2/authorize")
				.cookie(session)
				.accept(MediaType.TEXT_HTML)
				.queryParam("response_type", "code")
				.queryParam("client_id", clientId)
				.queryParam("redirect_uri", redirectUri)
				.queryParam("scope", scope)
				.queryParam("state", "st-" + UUID.randomUUID())
				.queryParam("code_challenge", challenge)
				.queryParam("code_challenge_method", "S256");
		if (organization != null) {
			req.queryParam("organization", organization);
		}
		MvcResult authRes = this.mockMvc.perform(req).andExpect(status().is3xxRedirection()).andReturn();
		String code = UriComponentsBuilder.fromUriString(authRes.getResponse().getRedirectedUrl())
				.build().getQueryParams().getFirst("code");
		assertThat(code).isNotBlank();

		MvcResult tokenRes = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("client_id", clientId)
						.param("code", code)
						.param("redirect_uri", redirectUri)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readTree(tokenRes.getResponse().getContentAsString());
	}

	private Cookie login(String realmSlug, String username) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", PASSWORD))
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

}
