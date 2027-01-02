package com.yigitucun.warden.organization;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.idp.application.ExternalOAuthClient;
import com.yigitucun.warden.idp.application.ExternalUserProfile;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.organization.application.DnsTxtResolver;
import com.yigitucun.warden.organization.application.OrganizationDomainService;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.organization.domain.OrganizationDomain;
import com.yigitucun.warden.organization.domain.OrganizationRole;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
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
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class HomeRealmDiscoveryIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "correct-horse-battery-staple";
	private static final String REDIRECT_URI = "https://portal.hrd.test/callback";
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
	private RoleService roleService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private OrganizationDomainService domainService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private DnsTxtResolver dnsTxtResolver;

	@MockitoBean
	private ExternalOAuthClient externalOAuthClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private String suffix;

	@BeforeEach
	void setUp() {
		reset(this.dnsTxtResolver, this.externalOAuthClient);
		this.suffix = UUID.randomUUID().toString().substring(0, 8);

		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(
						this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.userService.unlock(this.masterRealm.id(), admin.id());
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		this.acmeRealm = this.realmService.create("hrd-acme-" + this.suffix, "Acme Realm");
		this.globexRealm = this.realmService.create("hrd-globex-" + this.suffix, "Globex Realm");
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				cleanupRealmData(realm.id());
				this.realmService.delete(realm.id());
			}
		}
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :r")
				.param("r", this.masterRealm.id()).update();
		this.clientService.findAllByRealm(this.masterRealm.id())
				.forEach(c -> this.clientService.delete(this.masterRealm.id(), c.id()));
	}

	private void cleanupRealmData(UUID realmId) {
		this.jdbcClient.sql("DELETE FROM user_federated_identities WHERE realm_id = :r").param("r", realmId).update();
		this.jdbcClient.sql("DELETE FROM organization_domains WHERE realm_id = :r").param("r", realmId).update();
		this.jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :r").param("r", realmId).update();
		this.jdbcClient.sql("DELETE FROM realm_identity_providers WHERE realm_id = :r").param("r", realmId).update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :r").param("r", realmId).update();
		this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :r").param("r", realmId).update();
		this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :r").param("r", realmId).update();
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :r").param("r", realmId).update();
		this.jdbcClient.sql("DELETE FROM user_sessions WHERE realm_id = :r").param("r", realmId).update();
		this.userService.findAllByRealm(realmId).forEach(u -> {
			this.credentialService.deleteAllForUser(realmId, u.id());
			this.userService.delete(realmId, u.id());
		});
	}

	@Test
	void persistsRealmSettingThroughAdminUiRestApiAndExportImportRoundTrip() throws Exception {
		// Default is false (backward compatible)
		assertThat(this.realmService.getById(this.acmeRealm.id()).homeRealmDiscoveryEnabled()).isFalse();

		// 1. Admin UI toggle (with CSRF) ON and OFF, plus legacy form preservation
		Cookie adminCookie = loginAsMasterAdmin();
		this.mockMvc.perform(get("/admin/realms/" + this.acmeRealm.name()).cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("homeRealmDiscoveryEnabled")))
				.andExpect(content().string(containsString("Home Realm Discovery")));

		this.mockMvc.perform(post("/admin/realms/" + this.acmeRealm.name() + "/self-service")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("accessMode", "INVITE_ONLY")
						.param("passwordResetEnabled", "true")
						.param("emailAuthFieldsPresent", "true")
						.param("emailVerificationLinkEnabled", "true")
						.param("accountLinkingFieldsPresent", "true")
						.param("accountLinkingMode", "MANUAL_ONLY")
						.param("allowSelfServiceAccountLinking", "true")
						.param("homeRealmDiscoveryFieldsPresent", "true")
						.param("homeRealmDiscoveryEnabled", "true"))
				.andExpect(status().isOk());
		assertThat(this.realmService.getById(this.acmeRealm.id()).homeRealmDiscoveryEnabled()).isTrue();

		// Legacy POST omitting homeRealmDiscoveryFieldsPresent preserves true
		this.mockMvc.perform(post("/admin/realms/" + this.acmeRealm.name() + "/self-service")
						.cookie(adminCookie)
						.with(csrf())
						.param("passwordResetEnabled", "true"))
				.andExpect(status().is3xxRedirection());
		assertThat(this.realmService.getById(this.acmeRealm.id()).homeRealmDiscoveryEnabled()).isTrue();

		// Toggle OFF via Admin UI
		this.mockMvc.perform(post("/admin/realms/" + this.acmeRealm.name() + "/self-service")
						.cookie(adminCookie)
						.with(csrf())
						.param("passwordResetEnabled", "true")
						.param("homeRealmDiscoveryFieldsPresent", "true"))
				.andExpect(status().is3xxRedirection());
		assertThat(this.realmService.getById(this.acmeRealm.id()).homeRealmDiscoveryEnabled()).isFalse();

		// 2. Admin REST API GET + PATCH
		String apiToken = obtainMasterApiToken();
		this.mockMvc.perform(get("/api/v1/realms/" + this.acmeRealm.name())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.selfService.homeRealmDiscoveryEnabled").value(false));

		this.mockMvc.perform(patch("/api/v1/realms/" + this.acmeRealm.name())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"selfService": {"homeRealmDiscoveryEnabled": true}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.selfService.homeRealmDiscoveryEnabled").value(true));
		assertThat(this.realmService.getById(this.acmeRealm.id()).homeRealmDiscoveryEnabled()).isTrue();

		// 3. Realm Export / Import round-trip (JSON & YAML)
		String exportedJson = this.realmExportService.export(this.acmeRealm.id(), RealmExportFormat.JSON);
		assertThat(exportedJson).contains("\"homeRealmDiscoveryEnabled\" : true");

		String exportedYaml = this.realmExportService.export(this.acmeRealm.id(), RealmExportFormat.YAML);
		assertThat(exportedYaml).contains("homeRealmDiscoveryEnabled: true");

		String clonedSlug = "hrd-clone-" + this.suffix;
		this.realmImportService.importConfig(
				exportedYaml.replace("slug: " + this.acmeRealm.name(), "slug: " + clonedSlug),
				RealmExportFormat.YAML,
				RealmImportStrategy.CREATE_ONLY
		);
		assertThat(this.realmService.getByName(clonedSlug).homeRealmDiscoveryEnabled()).isTrue();
	}

	@Test
	void verifiedDomainSingleOrgSsoRedirectsPreservingSavedRequestOrgContextLoginHintAndAudit() throws Exception {
		this.realmService.updateHomeRealmDiscoveryEnabled(this.acmeRealm.id(), true);
		this.realmService.updateAccessSettings(this.acmeRealm.id(), AccessMode.OPEN, false);

		OAuth2ClientWithSecret portalClient = createOAuth2Client(this.acmeRealm.id(), "portal-app", ClientLoginExperience.BOTH);
		IdentityProvider okta = createOidcIdp(this.acmeRealm.id(), "okta", "Okta Enterprise");
		Organization org = this.organizationService.create(this.acmeRealm.id(), "acme-corp", "Acme Corp");
		this.organizationService.addApplication(this.acmeRealm.id(), org.id(), portalClient.client().id());
		this.organizationService.addConnection(this.acmeRealm.id(), org.id(), ClientConnectionType.IDP, okta.id(), true);
		OrganizationRole memberRole = this.organizationService.createRole(this.acmeRealm.id(), org.id(), "org-member", "Member");
		User alice = this.userService.create(this.acmeRealm.id(), "alice", "alice+work@acme.example", "Alice", "Smith");
		this.organizationService.addMember(this.acmeRealm.id(), org.id(), alice.id(), List.of(memberRole.id()));

		verifyAndEnableDiscovery(this.acmeRealm.id(), org.id(), "acme.example");

		// 1. Unauthenticated OAuth2 authorize with login_hint -> redirects to /login
		String verifier = "hrd-pkce-verifier-1234567890123456789012345678901234567890";
		String challenge = codeChallenge(verifier);
		MvcResult authorizeRedirect = this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", portalClient.client().clientId())
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile email")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256")
						.queryParam("login_hint", "alice+work@acme.example"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(authorizeRedirect.getResponse().getRedirectedUrl())
				.endsWith("/realms/" + this.acmeRealm.name() + "/login");
		Cookie session = authorizeRedirect.getResponse().getCookie("SESSION");
		assertThat(session).isNotNull();

		// 2. Step 1 GET /login renders Identifier-First form pre-filled with login_hint, NEVER auto-redirects on GET
		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login")
						.cookie(session)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("action=\"/realms/" + this.acmeRealm.name() + "/login/discover\"")))
				.andExpect(content().string(containsString("value=\"alice+work@acme.example\"")))
				.andExpect(content().string(containsString("Sign in with a passkey")))
				.andExpect(content().string(containsString("/realms/" + this.acmeRealm.name() + "/register")));

		// 3. Step 1 POST /login/discover -> direct redirect strictly to internal broker initiation endpoint
		MvcResult discoverResult = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.cookie(session)
						.with(csrf())
						.param("identifier", "  alice+work@ACME.EXAMPLE.  "))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/broker/okta/login"))
				.andReturn();

		// Audit event recorded
		List<AuditLog> routedAudits = this.auditLogService
				.findPageByRealm(this.acmeRealm.id(), AuditAction.HOME_REALM_DISCOVERY_ROUTED.name(), 0, 10)
				.items();
		assertThat(routedAudits).hasSize(1);
		assertThat(routedAudits.getFirst().details())
				.contains("org=" + org.publicId())
				.contains("domain=acme.example")
				.contains("provider=okta")
				.contains("mode=direct");

		// 4. Follow internal broker redirect -> upstream OIDC authorization URL includes URL-encoded login_hint
		MvcResult brokerInit = this.mockMvc.perform(get(discoverResult.getResponse().getRedirectedUrl())
						.cookie(session))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String upstreamUrl = brokerInit.getResponse().getRedirectedUrl();
		assertThat(upstreamUrl)
				.startsWith("https://okta.hrd.test/authorize?")
				.contains("login_hint=alice%2Bwork%40acme.example");
		String brokerState = extractQueryParam(upstreamUrl, "state");
		assertThat(brokerState).isNotBlank();

		// 5. Complete upstream broker callback -> redirects back to SavedRequest (/oauth2/authorize)
		when(this.externalOAuthClient.exchangeCodeForProfile(
				eq(okta), anyString(), eq("upstream-code-1"), anyString(), any(), any()))
				.thenReturn(new ExternalUserProfile(
						"okta-sub-alice", "alice+work@acme.example", true, "Alice", "Smith", "alice"));
		// Link existing local user to okta so federated login resolves to alice cleanly
		this.realmService.updateAccountLinkingSettings(
				this.acmeRealm.id(), com.yigitucun.warden.realm.domain.AccountLinkingMode.VERIFIED_EMAIL_AUTO, true);
		this.userService.setEmailVerified(this.acmeRealm.id(), alice.id(), true);

		MvcResult callbackResult = this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/broker/okta/callback")
						.cookie(session)
						.queryParam("code", "upstream-code-1")
						.queryParam("state", brokerState))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String backToAuthorize = callbackResult.getResponse().getRedirectedUrl();
		assertThat(backToAuthorize).contains("/realms/" + this.acmeRealm.name() + "/oauth2/authorize");
		Cookie authSession = callbackResult.getResponse().getCookie("SESSION");
		assertThat(authSession).isNotNull();

		// 6. Follow back to /oauth2/authorize -> org context bridged -> tokens carry org_id, org_name, org_roles
		MvcResult codeRedirect = this.mockMvc.perform(get(URI.create(backToAuthorize))
						.cookie(authSession)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String authCode = extractQueryParam(codeRedirect.getResponse().getRedirectedUrl(), "code");
		assertThat(authCode).isNotBlank();

		MvcResult tokenResponse = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/oauth2/token")
						.with(httpBasic(portalClient.client().clientId(), portalClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", authCode)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> tokens = JSON_MAPPER.readValue(tokenResponse.getResponse().getContentAsString(), MAP_TYPE);
		JWTClaimsSet accessClaims = SignedJWT.parse((String) tokens.get("access_token")).getJWTClaimsSet();
		assertThat(accessClaims.getStringClaim("org_id")).isEqualTo(org.publicId());
		assertThat(accessClaims.getStringClaim("org_name")).isEqualTo("acme-corp");
		assertThat(accessClaims.getStringListClaim("org_roles")).containsExactly("org-member");
	}

	@Test
	void unverifiedPendingAndDiscoveryDisabledDomainsNeverRouteToSso() throws Exception {
		this.realmService.updateHomeRealmDiscoveryEnabled(this.acmeRealm.id(), true);
		IdentityProvider okta = createOidcIdp(this.acmeRealm.id(), "okta", "Okta Enterprise");
		Organization org = this.organizationService.create(this.acmeRealm.id(), "acme-corp", "Acme Corp");
		this.organizationService.addConnection(this.acmeRealm.id(), org.id(), ClientConnectionType.IDP, okta.id(), true);

		// Pending (unverified) domain
		this.domainService.addDomain(this.acmeRealm.id(), org.id(), "pending.example", null, "admin", "127.0.0.1", "JUnit");

		// Verified domain with discovery_enabled = false
		OrganizationDomain verifiedOnly = this.domainService.addDomain(
				this.acmeRealm.id(), org.id(), "verified-off.example", null, "admin", "127.0.0.1", "JUnit");
		when(this.dnsTxtResolver.resolveTxtRecords("_warden-verify.verified-off.example"))
				.thenReturn(List.of(verifiedOnly.txtRecordValue()));
		this.domainService.verifyDomain(this.acmeRealm.id(), org.id(), verifiedOnly.id(), null, "admin", "127.0.0.1", "JUnit");

		for (String email : List.of("user@pending.example", "user@verified-off.example")) {
			MvcResult discover = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
							.with(csrf())
							.param("identifier", email))
					.andExpect(status().is3xxRedirection())
					.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login"))
					.andReturn();
			Cookie session = discover.getResponse().getCookie("SESSION");
			assertThat(session).isNotNull();

			this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login").cookie(session))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Enter your password to continue")))
					.andExpect(content().string(containsString(email)))
					.andExpect(content().string(not(containsString("Signing in to Acme Corp"))));
		}
	}

	@Test
	void crossRealmIsolationPreventsDomainRoutingAcrossRealms() throws Exception {
		this.realmService.updateHomeRealmDiscoveryEnabled(this.acmeRealm.id(), true);
		this.realmService.updateHomeRealmDiscoveryEnabled(this.globexRealm.id(), true);

		IdentityProvider acmeOkta = createOidcIdp(this.acmeRealm.id(), "okta", "Acme Okta");
		Organization acmeOrg = this.organizationService.create(this.acmeRealm.id(), "acme-corp", "Acme Corp");
		this.organizationService.addConnection(this.acmeRealm.id(), acmeOrg.id(), ClientConnectionType.IDP, acmeOkta.id(), true);
		verifyAndEnableDiscovery(this.acmeRealm.id(), acmeOrg.id(), "acme-only.example");

		// In Globex realm, alice@acme-only.example MUST NOT route to Acme's org or IdP
		MvcResult globexDiscover = this.mockMvc.perform(post("/realms/" + this.globexRealm.name() + "/login/discover")
						.with(csrf())
						.param("identifier", "alice@acme-only.example"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.globexRealm.name() + "/login"))
				.andReturn();
		Cookie globexSession = globexDiscover.getResponse().getCookie("SESSION");
		assertThat(globexSession).isNotNull();

		this.mockMvc.perform(get("/realms/" + this.globexRealm.name() + "/login").cookie(globexSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Enter your password to continue")))
				.andExpect(content().string(not(containsString("Acme Corp"))))
				.andExpect(content().string(not(containsString("/broker/okta/login"))));
	}

	@Test
	void multipleOrgSsoAndMixedLocalPlusSsoRenderAccurateChooser() throws Exception {
		this.realmService.updateHomeRealmDiscoveryEnabled(this.acmeRealm.id(), true);
		IdentityProvider okta = createOidcIdp(this.acmeRealm.id(), "okta", "Okta Enterprise");
		IdentityProvider entra = createOidcIdp(this.acmeRealm.id(), "entra", "Microsoft Entra");

		// 1. Multi-SSO org (no local password)
		Organization multiSsoOrg = this.organizationService.create(this.acmeRealm.id(), "multi-sso", "Multi SSO Corp");
		this.organizationService.addConnection(this.acmeRealm.id(), multiSsoOrg.id(), ClientConnectionType.IDP, okta.id(), true);
		this.organizationService.addConnection(this.acmeRealm.id(), multiSsoOrg.id(), ClientConnectionType.IDP, entra.id(), true);
		verifyAndEnableDiscovery(this.acmeRealm.id(), multiSsoOrg.id(), "multi.example");

		MvcResult multiDiscover = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.with(csrf())
						.param("identifier", "bob@multi.example"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login"))
				.andReturn();
		Cookie multiSession = multiDiscover.getResponse().getCookie("SESSION");
		assertThat(multiSession).isNotNull();

		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login").cookie(multiSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Choose how to sign in to Multi SSO Corp")))
				.andExpect(content().string(containsString("bob@multi.example")))
				.andExpect(content().string(containsString("Continue with Microsoft Entra")))
				.andExpect(content().string(containsString("Continue with Okta Enterprise")))
				.andExpect(content().string(not(containsString("name=\"password\""))));

		// Clicking a chooser provider passes login_hint and audits chooser routing
		MvcResult chooserBroker = this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/broker/entra/login")
						.cookie(multiSession))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(chooserBroker.getResponse().getRedirectedUrl())
				.contains("login_hint=bob%40multi.example");
		List<AuditLog> chooserAudits = this.auditLogService
				.findPageByRealm(this.acmeRealm.id(), AuditAction.HOME_REALM_DISCOVERY_ROUTED.name(), 0, 10)
				.items();
		assertThat(chooserAudits).anyMatch(log -> log.details().contains("provider=entra") && log.details().contains("mode=chooser"));

		// 2. Mixed org (single SSO + local password enabled)
		Organization hybridOrg = this.organizationService.create(this.acmeRealm.id(), "hybrid-org", "Hybrid Corp");
		this.organizationService.addConnection(this.acmeRealm.id(), hybridOrg.id(), ClientConnectionType.IDP, okta.id(), true);
		this.organizationService.addConnection(this.acmeRealm.id(), hybridOrg.id(), ClientConnectionType.PASSWORD, null, true);
		verifyAndEnableDiscovery(this.acmeRealm.id(), hybridOrg.id(), "hybrid.example");

		User hybridUser = this.userService.create(this.acmeRealm.id(), "carol", "carol@hybrid.example", "Carol", "Lee");
		this.credentialService.setPassword(this.acmeRealm.id(), hybridUser.id(), PASSWORD);
		this.organizationService.addMember(this.acmeRealm.id(), hybridOrg.id(), hybridUser.id(), List.of());

		MvcResult hybridDiscover = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.with(csrf())
						.param("identifier", "carol@hybrid.example"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login"))
				.andReturn();
		Cookie hybridSession = hybridDiscover.getResponse().getCookie("SESSION");
		assertThat(hybridSession).isNotNull();

		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login").cookie(hybridSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Choose how to sign in to Hybrid Corp")))
				.andExpect(content().string(containsString("Continue with Okta Enterprise")))
				.andExpect(content().string(containsString("name=\"password\"")))
				.andExpect(content().string(containsString("value=\"carol@hybrid.example\"")));

		// Completing local password login from hybrid chooser succeeds
		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login")
						.cookie(hybridSession)
						.with(csrf())
						.param("username", "carol@hybrid.example")
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/account"))
				.andExpect(authenticated().withUsername("carol"));
	}

	@Test
	void unknownEmailLocalEmailAndPlainUsernameBehaveIdenticallyRetainStep2OnErrorAndCompleteLogin() throws Exception {
		this.realmService.updateHomeRealmDiscoveryEnabled(this.acmeRealm.id(), true);
		User localUser = this.userService.create(this.acmeRealm.id(), "localuser", "localuser@local.example", "Local", "User");
		this.credentialService.setPassword(this.acmeRealm.id(), localUser.id(), PASSWORD);

		// Anti-enumeration: unknown email and existing local-only email behave identically
		MvcResult unknownDiscover = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.with(csrf())
						.param("identifier", "nobody@unknown.example"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login"))
				.andReturn();
		Cookie unknownSession = unknownDiscover.getResponse().getCookie("SESSION");
		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login").cookie(unknownSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Enter your password to continue")))
				.andExpect(content().string(containsString("nobody@unknown.example")));

		// Existing local email -> Step 2 -> bad password stays on Step 2 with identifier retained -> valid password succeeds
		MvcResult localEmailDiscover = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.with(csrf())
						.param("identifier", "localuser@local.example"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login"))
				.andReturn();
		Cookie localSession = localEmailDiscover.getResponse().getCookie("SESSION");
		assertThat(localSession).isNotNull();

		// Bad password -> redirects to /login?error -> stays on Step 2 with identifier retained!
		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login")
						.cookie(localSession)
						.with(csrf())
						.param("username", "localuser@local.example")
						.param("password", "wrong-password"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login?error"))
				.andExpect(unauthenticated());

		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login")
						.queryParam("error", "")
						.cookie(localSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Enter your password to continue")))
				.andExpect(content().string(containsString("localuser@local.example")))
				.andExpect(content().string(containsString("Sign in failed")));

		// Click "Change" -> returns to Step 1
		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover/reset")
						.cookie(localSession)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login"));

		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login").cookie(localSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("action=\"/realms/" + this.acmeRealm.name() + "/login/discover\"")));

		// Plain username -> Step 2 -> complete password login end-to-end
		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.cookie(localSession)
						.with(csrf())
						.param("identifier", "localuser"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login"));

		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login").cookie(localSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("value=\"localuser\"")));

		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login")
						.cookie(localSession)
						.with(csrf())
						.param("username", "localuser")
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/account"))
				.andExpect(authenticated().withUsername("localuser"));
	}

	@Test
	void classicModeIsUntouchedAndDiscoveryEnforcesCsrf() throws Exception {
		// Classic mode (default false) renders standard single-step login
		assertThat(this.realmService.getById(this.acmeRealm.id()).homeRealmDiscoveryEnabled()).isFalse();
		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("action=\"/realms/" + this.acmeRealm.name() + "/login\"")))
				.andExpect(content().string(containsString("name=\"username\"")))
				.andExpect(content().string(containsString("name=\"password\"")))
				.andExpect(content().string(not(containsString("/login/discover"))));

		// Direct POST to /login/discover while disabled redirects cleanly back to classic login
		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.with(csrf())
						.param("identifier", "alice@acme.example"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login"));

		// CSRF strictly enforced on discovery and reset endpoints
		this.realmService.updateHomeRealmDiscoveryEnabled(this.acmeRealm.id(), true);
		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.param("identifier", "alice@acme.example"))
				.andExpect(status().isForbidden());

		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover/reset"))
				.andExpect(status().isForbidden());

		// Blank identifier returns 422 on Step 1
		this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.with(csrf())
						.param("identifier", "   "))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Please enter a valid email address or username.")));
	}

	@Test
	void bothClientHidesOrgPromptWhenDisabledAndShowsWhenEnabled() throws Exception {
		OAuth2ClientWithSecret bothClient = createOAuth2Client(this.acmeRealm.id(), "both-prompt-app", ClientLoginExperience.BOTH);
		this.jdbcClient.sql("UPDATE oauth2_clients SET show_org_prompt = false WHERE id = :id")
				.param("id", bothClient.client().id())
				.update();
		this.clientService.clearCache();

		String verifier = "prompt-pkce-verifier-12345678901234567890123456789012345";
		String challenge = codeChallenge(verifier);
		MvcResult authorizeHidden = this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", bothClient.client().clientId())
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie hiddenSession = authorizeHidden.getResponse().getCookie("SESSION");
		assertThat(hiddenSession).isNotNull();

		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login")
						.cookie(hiddenSession)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/login/organization"))));

		this.jdbcClient.sql("UPDATE oauth2_clients SET show_org_prompt = true WHERE id = :id")
				.param("id", bothClient.client().id())
				.update();
		this.clientService.clearCache();

		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login")
						.cookie(hiddenSession)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/login/organization")))
				.andExpect(content().string(containsString("Sign in with your organization")));

		// Also verify HRD identifier-first step honors showOrgPrompt
		this.realmService.updateHomeRealmDiscoveryEnabled(this.acmeRealm.id(), true);
		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login")
						.cookie(hiddenSession)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/login/organization")));

		this.jdbcClient.sql("UPDATE oauth2_clients SET show_org_prompt = false WHERE id = :id")
				.param("id", bothClient.client().id())
				.update();
		this.clientService.clearCache();

		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/login")
						.cookie(hiddenSession)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/login/organization"))));
	}

	@Test
	void hrdJitProvisionsOrgMembershipForNewVerifiedEmployeeAndDeniesNegativeCases() throws Exception {
		this.realmService.updateHomeRealmDiscoveryEnabled(this.acmeRealm.id(), true);
		OAuth2ClientWithSecret portalClient = createOAuth2Client(this.acmeRealm.id(), "jit-portal-app", ClientLoginExperience.BOTH);
		IdentityProvider okta = createOidcIdp(this.acmeRealm.id(), "okta-jit", "Okta JIT");
		Organization org = this.organizationService.create(this.acmeRealm.id(), "jit-corp", "JIT Corp");
		this.organizationService.addApplication(this.acmeRealm.id(), org.id(), portalClient.client().id());
		this.organizationService.addConnection(this.acmeRealm.id(), org.id(), ClientConnectionType.IDP, okta.id(), true);
		verifyAndEnableDiscovery(this.acmeRealm.id(), org.id(), "jitcorp.example");

		// 1. Positive case: brand-new employee with verified domain email gets JIT user + org membership + audit + org_id token
		String verifier = "jit-pkce-verifier-1234567890123456789012345678901234567890";
		String challenge = codeChallenge(verifier);
		MvcResult authorizeRedirect = this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", portalClient.client().clientId())
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid profile email")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie session = authorizeRedirect.getResponse().getCookie("SESSION");
		assertThat(session).isNotNull();

		MvcResult discover = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.cookie(session)
						.with(csrf())
						.param("identifier", "newemp@jitcorp.example"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/broker/okta-jit/login"))
				.andReturn();
		MvcResult brokerInit = this.mockMvc.perform(get(discover.getResponse().getRedirectedUrl()).cookie(session))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String brokerState = extractQueryParam(brokerInit.getResponse().getRedirectedUrl(), "state");

		when(this.externalOAuthClient.exchangeCodeForProfile(
				eq(okta), anyString(), eq("jit-code-ok"), anyString(), any(), any()))
				.thenReturn(new ExternalUserProfile(
						"okta-sub-newemp", "newemp@jitcorp.example", true, "New", "Employee", "newemp"));

		MvcResult callbackOk = this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/broker/okta-jit/callback")
						.cookie(session)
						.queryParam("code", "jit-code-ok")
						.queryParam("state", brokerState))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String backToAuthorize = callbackOk.getResponse().getRedirectedUrl();
		assertThat(backToAuthorize).contains("/realms/" + this.acmeRealm.name() + "/oauth2/authorize");
		Cookie authSession = callbackOk.getResponse().getCookie("SESSION");
		assertThat(authSession).isNotNull();

		User createdUser = this.userService.findByEmail(this.acmeRealm.id(), "newemp@jitcorp.example").orElseThrow();
		assertThat(this.organizationService.isDirectMember(this.acmeRealm.id(), org.id(), createdUser.id())).isTrue();
		assertThat(this.auditLogService
				.findPageByRealm(this.acmeRealm.id(), AuditAction.ORGANIZATION_MEMBER_ADDED.name(), 0, 10)
				.items())
				.anyMatch(log -> log.details().contains("org=" + org.publicId())
						&& log.details().contains("user=" + createdUser.username())
						&& log.details().contains("source=jit_sso")
						&& log.details().contains("provider=okta-jit"));

		MvcResult codeRedirect = this.mockMvc.perform(get(URI.create(backToAuthorize))
						.cookie(authSession)
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String authCode = extractQueryParam(codeRedirect.getResponse().getRedirectedUrl(), "code");
		MvcResult tokenResponse = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/oauth2/token")
						.with(httpBasic(portalClient.client().clientId(), portalClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", authCode)
						.param("redirect_uri", REDIRECT_URI)
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> tokens = JSON_MAPPER.readValue(tokenResponse.getResponse().getContentAsString(), MAP_TYPE);
		JWTClaimsSet accessClaims = SignedJWT.parse((String) tokens.get("access_token")).getJWTClaimsSet();
		assertThat(accessClaims.getStringClaim("org_id")).isEqualTo(org.publicId());

		// 2a. Negative: existing user removed from org by admin is NOT re-added on next SSO login
		this.organizationService.removeMember(this.acmeRealm.id(), org.id(), createdUser.id());
		assertThat(this.organizationService.isDirectMember(this.acmeRealm.id(), org.id(), createdUser.id())).isFalse();
		MvcResult reAuth = this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", portalClient.client().clientId())
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie removedSession = reAuth.getResponse().getCookie("SESSION");
		MvcResult removedDiscover = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.cookie(removedSession)
						.with(csrf())
						.param("identifier", "newemp@jitcorp.example"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		MvcResult removedInit = this.mockMvc.perform(get(removedDiscover.getResponse().getRedirectedUrl()).cookie(removedSession))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String removedState = extractQueryParam(removedInit.getResponse().getRedirectedUrl(), "state");
		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/broker/okta-jit/callback")
						.cookie(removedSession)
						.queryParam("code", "jit-code-ok")
						.queryParam("state", removedState))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login?error=organization"));
		assertThat(this.organizationService.isDirectMember(this.acmeRealm.id(), org.id(), createdUser.id())).isFalse();

		// 2b. Negative: unverified IdP email is NOT JIT-added to org
		MvcResult unvAuth = this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", portalClient.client().clientId())
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie unvSession = unvAuth.getResponse().getCookie("SESSION");
		MvcResult unvDiscover = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.cookie(unvSession)
						.with(csrf())
						.param("identifier", "unv@jitcorp.example"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		MvcResult unvInit = this.mockMvc.perform(get(unvDiscover.getResponse().getRedirectedUrl()).cookie(unvSession))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String unvState = extractQueryParam(unvInit.getResponse().getRedirectedUrl(), "state");
		when(this.externalOAuthClient.exchangeCodeForProfile(
				eq(okta), anyString(), eq("jit-code-unv"), anyString(), any(), any()))
				.thenReturn(new ExternalUserProfile(
						"okta-sub-unv", "unv@jitcorp.example", false, "Unv", "User", "unvuser"));
		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/broker/okta-jit/callback")
						.cookie(unvSession)
						.queryParam("code", "jit-code-unv")
						.queryParam("state", unvState))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login?error=organization"));
		User unvUser = this.userService.findByEmail(this.acmeRealm.id(), "unv@jitcorp.example").orElseThrow();
		assertThat(this.organizationService.isDirectMember(this.acmeRealm.id(), org.id(), unvUser.id())).isFalse();

		// 2c. Negative: mismatched domain evil@other.example is NOT JIT-added to org
		MvcResult evilAuth = this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", portalClient.client().clientId())
						.queryParam("redirect_uri", REDIRECT_URI)
						.queryParam("scope", "openid")
						.queryParam("code_challenge", challenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie evilSession = evilAuth.getResponse().getCookie("SESSION");
		MvcResult evilDiscover = this.mockMvc.perform(post("/realms/" + this.acmeRealm.name() + "/login/discover")
						.cookie(evilSession)
						.with(csrf())
						.param("identifier", "victim@jitcorp.example"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		MvcResult evilInit = this.mockMvc.perform(get(evilDiscover.getResponse().getRedirectedUrl()).cookie(evilSession))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String evilState = extractQueryParam(evilInit.getResponse().getRedirectedUrl(), "state");
		when(this.externalOAuthClient.exchangeCodeForProfile(
				eq(okta), anyString(), eq("jit-code-evil"), anyString(), any(), any()))
				.thenReturn(new ExternalUserProfile(
						"okta-sub-evil", "evil@other.example", true, "Evil", "User", "eviluser"));
		this.mockMvc.perform(get("/realms/" + this.acmeRealm.name() + "/broker/okta-jit/callback")
						.cookie(evilSession)
						.queryParam("code", "jit-code-evil")
						.queryParam("state", evilState))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + this.acmeRealm.name() + "/login?error=organization"));
		User evilUser = this.userService.findByEmail(this.acmeRealm.id(), "evil@other.example").orElseThrow();
		assertThat(this.organizationService.isDirectMember(this.acmeRealm.id(), org.id(), evilUser.id())).isFalse();
	}

	private IdentityProvider createOidcIdp(UUID realmId, String alias, String displayName) {
		return this.identityProviderService.create(
				realmId,
				IdentityProviderPreset.OIDC,
				alias,
				displayName,
				true,
				"client-" + alias,
				"secret-" + alias,
				"https://" + alias + ".hrd.test",
				"https://" + alias + ".hrd.test/authorize",
				"https://" + alias + ".hrd.test/token",
				"https://" + alias + ".hrd.test/userinfo",
				"https://" + alias + ".hrd.test/jwks",
				"openid email profile",
				"sub",
				"email",
				"name",
				true
		);
	}

	private void verifyAndEnableDiscovery(UUID realmId, UUID orgId, String domain) {
		OrganizationDomain pending = this.domainService.addDomain(
				realmId, orgId, domain, null, "admin", "127.0.0.1", "JUnit");
		when(this.dnsTxtResolver.resolveTxtRecords("_warden-verify." + domain))
				.thenReturn(List.of(pending.txtRecordValue()));
		this.domainService.verifyDomain(realmId, orgId, pending.id(), null, "admin", "127.0.0.1", "JUnit");
		this.domainService.setDiscoveryEnabled(realmId, orgId, pending.id(), true, null, "admin", "127.0.0.1", "JUnit");
	}

	private OAuth2ClientWithSecret createOAuth2Client(UUID realmId, String clientId, ClientLoginExperience exp) {
		OAuth2ClientWithSecret created = this.clientService.create(
				realmId,
				clientId,
				new OAuth2ClientSettings(
						clientId,
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of(REDIRECT_URI),
						List.of(),
						List.of("openid", "profile", "email"),
						true,
						false,
						900,
						3600
				)
		);
		this.jdbcClient.sql("UPDATE oauth2_clients SET login_experience = :exp WHERE id = :id")
				.param("exp", exp.name())
				.param("id", created.client().id())
				.update();
		this.clientService.clearCache();
		return created;
	}

	private Cookie loginAsMasterAdmin() throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie cookie = result.getResponse().getCookie("SESSION");
		assertThat(cookie).isNotNull();
		return cookie;
	}

	private String obtainMasterApiToken() throws Exception {
		OAuth2ClientWithSecret apiClient = this.clientService.create(
				this.masterRealm.id(),
				"hrd-api-admin-" + this.suffix,
				new OAuth2ClientSettings(
						"HRD API Admin",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ, AdminApiScopes.WRITE),
						false,
						false,
						900,
						3600
				)
		);
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/master/oauth2/token")
						.with(httpBasic(apiClient.client().clientId(), apiClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		return JSON_MAPPER.readTree(tokenResult.getResponse().getContentAsString())
				.get("access_token").asString();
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
