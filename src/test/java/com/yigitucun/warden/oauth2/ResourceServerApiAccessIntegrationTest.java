package com.yigitucun.warden.oauth2;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.jwk.infrastructure.JwkKeyRepository;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.resourceserver.application.InvalidResourceTargetException;
import com.yigitucun.warden.resourceserver.application.ResourceServerNotFoundException;
import com.yigitucun.warden.resourceserver.application.ResourceServerService;
import com.yigitucun.warden.resourceserver.domain.ApiAccessChannel;
import com.yigitucun.warden.resourceserver.domain.ResourceServer;
import com.yigitucun.warden.resourceserver.domain.ResourceServerScope;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class ResourceServerApiAccessIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "correct-horse-battery-staple";
	private static final String USER_PASSWORD = "user-horse-battery-staple";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};
	private static final Pattern INLINE_SCRIPT_PATTERN =
			Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN =
			Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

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
	private RoleRepository roleRepository;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private ResourceServerService resourceServerService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private JwkKeyRepository jwkKeyRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm otherRealm;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(
						this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.otherRealm = this.realmService.create("other", "Other Org");
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jwkKeyRepository.deleteAll();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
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
		this.resourceServerService.findAllByRealm(this.masterRealm.id())
				.forEach(rs -> this.resourceServerService.delete(this.masterRealm.id(), rs.id()));
		this.userService.findAllByRealm(this.masterRealm.id()).forEach(u -> {
			this.credentialService.deleteAllForUser(this.masterRealm.id(), u.id());
			this.userService.delete(this.masterRealm.id(), u.id());
		});
		this.roleRepository.deleteAll();
	}

	@Test
	void crudRealmIsolationScopePruningAndChannelCompatibility() {
		ResourceServer orders = this.resourceServerService.create(
				this.acmeRealm.id(), "https://api.acme.test/orders", "Orders API", "Order operations", 300, true);
		ResourceServerScope readScope = this.resourceServerService.addScope(
				this.acmeRealm.id(), orders.id(), "orders:read", "Read orders");
		this.resourceServerService.addScope(
				this.acmeRealm.id(), orders.id(), "orders:write", "Write orders");

		// Immutable identifier check
		assertThatThrownBy(() -> this.resourceServerService.assertIdentifierUnchanged(orders, "https://api.acme.test/other"))
				.isInstanceOf(IllegalArgumentException.class);

		// Cross-realm isolation
		assertThatThrownBy(() -> this.resourceServerService.getById(this.otherRealm.id(), orders.id()))
				.isInstanceOf(ResourceServerNotFoundException.class);
		assertThat(this.resourceServerService.findByIdentifier(this.otherRealm.id(), orders.identifier())).isEmpty();

		OAuth2ClientWithSecret authCodeOnly = createAuthCodeClient("web-only", false);
		OAuth2ClientWithSecret m2mOnly = createM2mClient("m2m-only");

		// Incompatible channels rejected
		assertThatThrownBy(() -> this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), authCodeOnly.client().id(), orders.id(),
				ApiAccessChannel.CLIENT_M2M, true, List.of("orders:read")))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), m2mOnly.client().id(), orders.id(),
				ApiAccessChannel.USER_DELEGATED, true, List.of("orders:read")))
				.isInstanceOf(IllegalArgumentException.class);

		// Cross-realm client grant rejected
		OAuth2ClientWithSecret otherClient = this.clientService.create(
				this.otherRealm.id(),
				"other-m2m",
				new OAuth2ClientSettings(
						"Other M2M",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(),
						false,
						false,
						900,
						3600
				)
		);
		assertThatThrownBy(() -> this.resourceServerService.updateClientChannelAccess(
				this.otherRealm.id(), otherClient.client().id(), orders.id(),
				ApiAccessChannel.CLIENT_M2M, true, List.of("orders:read")))
				.isInstanceOf(ResourceServerNotFoundException.class);

		// Grant both scopes to m2mOnly, then delete readScope -> pruned atomically
		this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), m2mOnly.client().id(), orders.id(),
				ApiAccessChannel.CLIENT_M2M, true, List.of("orders:read", "orders:write"));

		this.resourceServerService.deleteScope(this.acmeRealm.id(), orders.id(), readScope.id());

		var view = this.resourceServerService.findClientApiAccessViews(this.acmeRealm.id(), m2mOnly.client().id())
				.getFirst();
		assertThat(view.clientM2mScopes()).containsExactly("orders:write");
		assertThat(view.definedScopes()).extracting(ResourceServerScope::name).containsExactly("orders:write");

		// Also validate invalid_target when validating ungranted realm
		assertThatThrownBy(() -> this.resourceServerService.validateAuthorizationTarget(
				this.otherRealm.id(), otherClient.client().id(), ApiAccessChannel.CLIENT_M2M,
				List.of(orders.identifier())))
				.isInstanceOf(InvalidResourceTargetException.class);
	}

	@Test
	void clientCredentialsEnforcesRfc8707AudienceScopeTtlAndChannelIsolation() throws Exception {
		ResourceServer orders = this.resourceServerService.create(
				this.acmeRealm.id(), "https://api.acme.test/orders", "Orders API", null, 300, true);
		this.resourceServerService.addScope(this.acmeRealm.id(), orders.id(), "orders:read", "Read");
		this.resourceServerService.addScope(this.acmeRealm.id(), orders.id(), "orders:write", "Write");

		ResourceServer billing = this.resourceServerService.create(
				this.acmeRealm.id(), "https://api.acme.test/billing", "Billing API", null, 120, true);
		this.resourceServerService.addScope(this.acmeRealm.id(), billing.id(), "billing:read", "Read billing");

		ResourceServer userOnly = this.resourceServerService.create(
				this.acmeRealm.id(), "https://api.acme.test/profile", "Profile API", null, null, true);
		this.resourceServerService.addScope(this.acmeRealm.id(), userOnly.id(), "profile:read", "Read profile");

		ResourceServer disabledApi = this.resourceServerService.create(
				this.acmeRealm.id(), "https://api.acme.test/disabled", "Disabled API", null, null, false);

		OAuth2ClientWithSecret m2m = createM2mClient("svc-orders");
		this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), m2m.client().id(), orders.id(),
				ApiAccessChannel.CLIENT_M2M, true, List.of("orders:read"));
		this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), m2m.client().id(), billing.id(),
				ApiAccessChannel.CLIENT_M2M, true, List.of("billing:read"));
		this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), m2m.client().id(), disabledApi.id(),
				ApiAccessChannel.CLIENT_M2M, true, List.of());

		// Single resource: exact aud, scope, and TTL override (300s vs client 900s)
		MvcResult singleResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("svc-orders", m2m.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("resource", orders.identifier())
						.param("scope", "orders:read"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> singleBody = parseJson(singleResult.getResponse().getContentAsString());
		JWTClaimsSet singleClaims = SignedJWT.parse((String) singleBody.get("access_token")).getJWTClaimsSet();
		assertThat(singleClaims.getAudience()).containsExactly(orders.identifier());
		assertThat(extractScopes(singleClaims)).containsExactly("orders:read");
		long singleTtl = singleClaims.getExpirationTime().toInstant().getEpochSecond()
				- singleClaims.getIssueTime().toInstant().getEpochSecond();
		assertThat(singleTtl).isEqualTo(300L);

		// Multiple resources: aud contains both, TTL uses MINIMUM (120s)
		MvcResult multiResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("svc-orders", m2m.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("resource", orders.identifier(), billing.identifier())
						.param("scope", "orders:read billing:read"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> multiBody = parseJson(multiResult.getResponse().getContentAsString());
		JWTClaimsSet multiClaims = SignedJWT.parse((String) multiBody.get("access_token")).getJWTClaimsSet();
		assertThat(multiClaims.getAudience()).containsExactlyInAnyOrder(orders.identifier(), billing.identifier());
		assertThat(extractScopes(multiClaims)).containsExactlyInAnyOrder("orders:read", "billing:read");
		long multiTtl = multiClaims.getExpirationTime().toInstant().getEpochSecond()
				- multiClaims.getIssueTime().toInstant().getEpochSecond();
		assertThat(multiTtl).isEqualTo(120L);

		// Ungranted scope -> invalid_scope
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("svc-orders", m2m.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("resource", orders.identifier())
						.param("scope", "orders:write"))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_scope"));

		// USER_DELEGATED-only API from client_credentials -> invalid_target
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("svc-orders", m2m.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("resource", userOnly.identifier()))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_target"));

		// Disabled Resource Server -> invalid_target
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("svc-orders", m2m.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("resource", disabledApi.identifier()))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_target"));

		// Legacy client_credentials without resource parameter continues working unchanged
		MvcResult legacyResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("svc-orders", m2m.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", "legacy:read"))
				.andExpect(status().isOk())
				.andReturn();
		JWTClaimsSet legacyClaims = SignedJWT.parse(
				(String) parseJson(legacyResult.getResponse().getContentAsString()).get("access_token")).getJWTClaimsSet();
		assertThat(legacyClaims.getAudience()).containsExactly("svc-orders");
		long legacyTtl = legacyClaims.getExpirationTime().toInstant().getEpochSecond()
				- legacyClaims.getIssueTime().toInstant().getEpochSecond();
		assertThat(legacyTtl).isEqualTo(900L);
	}

	@Test
	void authorizationCodeAndRefreshTokenPreserveAndEnforceMultipleResourcesAndConsent() throws Exception {
		User alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "User");
		this.credentialService.setPassword(this.acmeRealm.id(), alice.id(), USER_PASSWORD);

		ResourceServer orders = this.resourceServerService.create(
				this.acmeRealm.id(), "https://api.acme.test/orders", "Orders API", null, 240, true);
		this.resourceServerService.addScope(this.acmeRealm.id(), orders.id(), "orders:read", "Read orders");
		this.resourceServerService.addScope(this.acmeRealm.id(), orders.id(), "orders:write", "Write orders");

		ResourceServer billing = this.resourceServerService.create(
				this.acmeRealm.id(), "https://api.acme.test/billing", "Billing API", null, 180, true);
		this.resourceServerService.addScope(this.acmeRealm.id(), billing.id(), "billing:read", "Read billing");

		ResourceServer m2mOnlyApi = this.resourceServerService.create(
				this.acmeRealm.id(), "https://api.acme.test/internal", "Internal M2M API", null, null, true);

		OAuth2ClientWithSecret webApp = createAuthCodeClient("portal-web", true);
		this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), webApp.client().id(), orders.id(),
				ApiAccessChannel.USER_DELEGATED, true, List.of("orders:read"));
		this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), webApp.client().id(), billing.id(),
				ApiAccessChannel.USER_DELEGATED, true, List.of("billing:read"));

		Cookie userSession = loginUser("acme", "alice", USER_PASSWORD);

		// M2M-only API rejected on /oauth2/authorize with invalid_target
		MvcResult m2mReject = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(userSession)
						.queryParam("response_type", "code")
						.queryParam("client_id", "portal-web")
						.queryParam("redirect_uri", "https://portal.acme.test/callback")
						.queryParam("scope", "openid")
						.queryParam("resource", m2mOnlyApi.identifier())
						.queryParam("state", "st-m2m")
						.queryParam("code_challenge", s256Challenge("verifier-1"))
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(m2mReject.getResponse().getRedirectedUrl()).contains("error=invalid_target");

		// Multi-resource authorization_code + consent flow
		String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
		MvcResult authRedirect = this.mockMvc.perform(get("/realms/acme/oauth2/authorize")
						.cookie(userSession)
						.queryParam("response_type", "code")
						.queryParam("client_id", "portal-web")
						.queryParam("redirect_uri", "https://portal.acme.test/callback")
						.queryParam("scope", "openid profile orders:read billing:read")
						.queryParam("resource", orders.identifier(), billing.identifier())
						.queryParam("state", "st-consent")
						.queryParam("code_challenge", s256Challenge(verifier))
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String consentUrl = authRedirect.getResponse().getRedirectedUrl();
		assertThat(consentUrl).contains("/realms/acme/oauth2/consent");
		URI consentUri = URI.create(consentUrl);

		// Consent page renders API scopes and descriptions
		this.mockMvc.perform(get(consentUri).cookie(userSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("orders:read")))
				.andExpect(content().string(containsString("Read orders")))
				.andExpect(content().string(containsString("billing:read")));

		String stateParam = URLDecoder.decode(
				UriComponentsBuilder.fromUri(consentUri).build().getQueryParams().getFirst("state"),
				StandardCharsets.UTF_8);
		MvcResult approveResult = this.mockMvc.perform(post("/realms/acme/oauth2/authorize")
						.cookie(userSession)
						.with(csrf())
						.param("client_id", "portal-web")
						.param("state", stateParam)
						.param("scope", "profile")
						.param("scope", "orders:read")
						.param("scope", "billing:read"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String code = UriComponentsBuilder.fromUriString(approveResult.getResponse().getRedirectedUrl())
				.build().getQueryParams().getFirst("code");
		assertThat(code).isNotBlank();

		// Exchange code -> access_token has both aud values + min TTL (180s), id_token keeps client_id aud
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("portal-web", webApp.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "authorization_code")
						.param("code", code)
						.param("redirect_uri", "https://portal.acme.test/callback")
						.param("code_verifier", verifier))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> tokenBody = parseJson(tokenResult.getResponse().getContentAsString());
		JWTClaimsSet atClaims = SignedJWT.parse((String) tokenBody.get("access_token")).getJWTClaimsSet();
		JWTClaimsSet idClaims = SignedJWT.parse((String) tokenBody.get("id_token")).getJWTClaimsSet();
		assertThat(atClaims.getAudience()).containsExactlyInAnyOrder(orders.identifier(), billing.identifier());
		assertThat(extractScopes(atClaims)).contains("orders:read", "billing:read", "openid", "profile");
		long atTtl = atClaims.getExpirationTime().toInstant().getEpochSecond()
				- atClaims.getIssueTime().toInstant().getEpochSecond();
		assertThat(atTtl).isEqualTo(180L);
		assertThat(idClaims.getAudience()).containsExactly("portal-web");

		String refreshToken1 = (String) tokenBody.get("refresh_token");
		assertThat(refreshToken1).isNotBlank();

		// Refresh WITHOUT resource parameter preserves original authorized audiences and min TTL (180s)
		MvcResult refreshWithoutResourceResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("portal-web", webApp.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refreshToken1))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> refreshNoResBody = parseJson(refreshWithoutResourceResult.getResponse().getContentAsString());
		JWTClaimsSet refreshNoResClaims = SignedJWT.parse((String) refreshNoResBody.get("access_token")).getJWTClaimsSet();
		assertThat(refreshNoResClaims.getAudience()).containsExactlyInAnyOrder(orders.identifier(), billing.identifier());
		assertThat(extractScopes(refreshNoResClaims)).contains("orders:read", "billing:read", "openid", "profile");
		long refreshNoResTtl = refreshNoResClaims.getExpirationTime().toInstant().getEpochSecond()
				- refreshNoResClaims.getIssueTime().toInstant().getEpochSecond();
		assertThat(refreshNoResTtl).isEqualTo(180L);
		refreshToken1 = (String) refreshNoResBody.get("refresh_token");
		assertThat(refreshToken1).isNotBlank();

		// Refresh attempting to escalate to m2mOnlyApi -> invalid_target
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("portal-web", webApp.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refreshToken1)
						.param("resource", m2mOnlyApi.identifier()))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_target"));

		// Refresh downscoping resource without narrowing scope -> invalid_scope (cannot carry billing:read onto orders-only token)
		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("portal-web", webApp.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refreshToken1)
						.param("resource", orders.identifier()))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_scope"));

		// Refresh downscoping to orders only with narrowed scopes -> aud=[orders], TTL=240s
		MvcResult refreshResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("portal-web", webApp.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refreshToken1)
						.param("resource", orders.identifier())
						.param("scope", "openid profile orders:read"))
				.andExpect(status().isOk())
				.andReturn();
		Map<String, Object> refreshBody = parseJson(refreshResult.getResponse().getContentAsString());
		JWTClaimsSet refreshedClaims = SignedJWT.parse((String) refreshBody.get("access_token")).getJWTClaimsSet();
		assertThat(refreshedClaims.getAudience()).containsExactly(orders.identifier());
		assertThat(extractScopes(refreshedClaims)).containsExactlyInAnyOrder("openid", "profile", "orders:read");
		long refreshedTtl = refreshedClaims.getExpirationTime().toInstant().getEpochSecond()
				- refreshedClaims.getIssueTime().toInstant().getEpochSecond();
		assertThat(refreshedTtl).isEqualTo(240L);

		String refreshToken2 = (String) refreshBody.get("refresh_token");

		// Revoke billing grant -> refresh without resource (which includes billing) fails with invalid_target
		this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), webApp.client().id(), billing.id(),
				ApiAccessChannel.USER_DELEGATED, false, List.of());

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("portal-web", webApp.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refreshToken2))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_target"));

		// Restore billing grant, disable orders resource server -> refresh without resource still fails with invalid_target
		this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), webApp.client().id(), billing.id(),
				ApiAccessChannel.USER_DELEGATED, true, List.of("billing:read"));
		this.resourceServerService.setEnabled(this.acmeRealm.id(), orders.id(), false);

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic("portal-web", webApp.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "refresh_token")
						.param("refresh_token", refreshToken2))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_target"));
	}

	@Test
	void realmExportImportRoundTripPreservesResourceServersAndApiAccess() {
		ResourceServer orders = this.resourceServerService.create(
				this.acmeRealm.id(), "https://api.acme.test/orders", "Orders API", "Orders", 300, true);
		this.resourceServerService.addScope(this.acmeRealm.id(), orders.id(), "orders:read", "Read orders");
		this.resourceServerService.addScope(this.acmeRealm.id(), orders.id(), "orders:write", "Write orders");

		OAuth2ClientWithSecret m2m = createM2mClient("export-m2m");
		this.resourceServerService.updateClientChannelAccess(
				this.acmeRealm.id(), m2m.client().id(), orders.id(),
				ApiAccessChannel.CLIENT_M2M, true, List.of("orders:read"));

		String yaml = this.realmExportService.export(this.acmeRealm.id(), RealmExportFormat.YAML);
		assertThat(yaml).contains("https://api.acme.test/orders");
		assertThat(yaml).contains("orders:read");
		assertThat(yaml).contains("CLIENT_M2M");

		String reimportedYaml = yaml.replace("slug: \"acme\"", "slug: \"acme-copy\"")
				.replace("slug: acme", "slug: acme-copy");
		var summary = this.realmImportService.importConfig(
				reimportedYaml, RealmExportFormat.YAML, RealmImportStrategy.CREATE_ONLY);
		assertThat(summary.createdCount()).isGreaterThan(0);

		Realm copied = this.realmService.getByName("acme-copy");
		ResourceServer copiedRs = this.resourceServerService
				.findByIdentifier(copied.id(), "https://api.acme.test/orders")
				.orElseThrow();
		assertThat(copiedRs.accessTokenTtlSeconds()).isEqualTo(300);
		assertThat(this.resourceServerService.findScopes(copied.id(), copiedRs.id()))
				.extracting(ResourceServerScope::name)
				.containsExactly("orders:read", "orders:write");

		var copiedClient = this.clientService.findByClientId(copied.id(), "export-m2m").orElseThrow();
		var copiedViews = this.resourceServerService.findClientApiAccessViews(copied.id(), copiedClient.id());
		assertThat(copiedViews).hasSize(1);
		assertThat(copiedViews.getFirst().clientM2mEnabled()).isTrue();
		assertThat(copiedViews.getFirst().clientM2mScopes()).containsExactly("orders:read");

		// Backward compatibility: older document with null resourceServers/apiAccess imports cleanly
		RealmConfigDocument legacyDoc = new RealmConfigDocument(
				1,
				Instant.now(),
				new RealmConfigDocument.RealmConfig(
						"legacy-import",
						"Legacy",
						true,
						null,
						null,
						null,
						null,
						List.of(),
						List.of(),
						List.of(new RealmConfigDocument.ClientConfig(
								"legacy-client",
								"Legacy Client",
								true,
								null,
								List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
								List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
								List.of(),
								List.of(),
								List.of("read"),
								false,
								false,
								false,
								900,
								3600
						)),
						List.of(),
						null
				)
		);
		this.realmImportService.importDocument(legacyDoc, RealmImportStrategy.CREATE_ONLY);
		assertThat(this.realmService.findByName("legacy-import")).isPresent();
	}

	@Test
	void adminRestApiAndAdminUiEnforceCspHtmxBoostAndProgressBars() throws Exception {
		// REST API CRUD using master admin token
		OAuth2ClientWithSecret apiClient = this.clientService.create(
				this.masterRealm.id(),
				"master-api-admin",
				new OAuth2ClientSettings(
						"API Admin",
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
		MvcResult apiTokenResult = this.mockMvc.perform(post("/realms/master/oauth2/token")
						.with(httpBasic("master-api-admin", apiClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		String bearer = (String) parseJson(apiTokenResult.getResponse().getContentAsString()).get("access_token");

		MvcResult createRsResult = this.mockMvc.perform(post("/api/v1/realms/acme/resource-servers")
						.header("Authorization", "Bearer " + bearer)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "identifier": "https://api.acme.test/inventory",
								  "name": "Inventory API",
								  "description": "Stock service",
								  "accessTokenTtlSeconds": 300,
								  "scopes": [{"name": "stock:read", "description": "Read stock"}, {"name": "stock:write"}]
								}
								"""))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.identifier").value("https://api.acme.test/inventory"))
				.andReturn();
		String rsId = (String) parseJson(createRsResult.getResponse().getContentAsString()).get("id");

		// Identifier change rejected with 400
		this.mockMvc.perform(patch("/api/v1/realms/acme/resource-servers/" + rsId)
						.header("Authorization", "Bearer " + bearer)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"identifier": "https://api.acme.test/renamed"}
								"""))
				.andExpect(status().isBadRequest());

		OAuth2ClientWithSecret m2m = createM2mClient("ui-m2m");
		this.mockMvc.perform(put("/api/v1/realms/acme/clients/ui-m2m/api-access/" + rsId)
						.header("Authorization", "Bearer " + bearer)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"clientM2mEnabled": true, "clientM2mScopes": ["stock:read"]}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.clientM2m.enabled").value(true))
				.andExpect(jsonPath("$.clientM2m.allowedScopes[0]").value("stock:read"));

		// Admin UI checks
		Cookie adminSession = loginUser("master", "admin", ADMIN_PASSWORD);

		String listHtml = this.mockMvc.perform(get("/admin/realms/acme/apis").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Inventory API")))
				.andExpect(content().string(containsString("hx-boost=\"true\"")))
				.andReturn().getResponse().getContentAsString();
		assertStrictCspMarkup(listHtml);

		String detailHtml = this.mockMvc.perform(get("/admin/realms/acme/apis/" + rsId).cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("stock:read")))
				.andExpect(content().string(containsString("hx-boost=\"true\"")))
				.andReturn().getResponse().getContentAsString();
		assertStrictCspMarkup(detailHtml);

		String tabHtml = this.mockMvc.perform(get("/admin/realms/acme/clients/" + m2m.client().id() + "?tab=api-access")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<progress class=\"warden-progress")))
				.andExpect(content().string(containsString("1 / 2 scopes")))
				.andExpect(content().string(containsString("hx-boost=\"true\"")))
				.andReturn().getResponse().getContentAsString();
		assertStrictCspMarkup(tabHtml);

		// HTMX save updates grant matrix
		String updatedTab = this.mockMvc.perform(post("/admin/realms/acme/clients/" + m2m.client().id() + "/api-access/" + rsId)
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("clientM2mEnabled", "true")
						.param("clientM2mScopes", "stock:read", "stock:write"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("2 / 2 scopes")))
				.andReturn().getResponse().getContentAsString();
		assertStrictCspMarkup(updatedTab);

		// HTMX incompatible channel returns 422 with dialog error
		this.mockMvc.perform(post("/admin/realms/acme/clients/" + m2m.client().id() + "/api-access/" + rsId)
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("userDelegatedEnabled", "true")
						.param("userDelegatedScopes", "stock:read"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("data-dialog-error=\"true\"")))
				.andExpect(content().string(containsString("data-auto-open-dialog=\"true\"")));

		// Delete scope & server via REST API
		this.mockMvc.perform(delete("/api/v1/realms/acme/resource-servers/" + rsId + "/scopes/stock:write")
						.header("Authorization", "Bearer " + bearer))
				.andExpect(status().isNoContent());
		this.mockMvc.perform(delete("/api/v1/realms/acme/resource-servers/" + rsId)
						.header("Authorization", "Bearer " + bearer))
				.andExpect(status().isNoContent());
	}

	private OAuth2ClientWithSecret createM2mClient(String clientId) {
		return this.clientService.create(
				this.acmeRealm.id(),
				clientId,
				new OAuth2ClientSettings(
						clientId,
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of("legacy:read"),
						false,
						false,
						900,
						3600
				)
		);
	}

	private OAuth2ClientWithSecret createAuthCodeClient(String clientId, boolean requireConsent) {
		return this.clientService.create(
				this.acmeRealm.id(),
				clientId,
				new OAuth2ClientSettings(
						clientId,
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(
								OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE,
								OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN
						),
						List.of("https://portal.acme.test/callback"),
						List.of(),
						List.of("openid", "profile"),
						true,
						requireConsent,
						900,
						3600
				)
		);
	}

	private Cookie loginUser(String realm, String username, String password) throws Exception {
		MvcResult loginResult = this.mockMvc.perform(post("/realms/" + realm + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private static String s256Challenge(String verifier) throws Exception {
		MessageDigest digest = MessageDigest.getInstance("SHA-256");
		byte[] hash = digest.digest(verifier.getBytes(StandardCharsets.US_ASCII));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
	}

	@SuppressWarnings("unchecked")
	private static List<String> extractScopes(JWTClaimsSet claims) {
		Object scopeClaim = claims.getClaim("scope");
		if (scopeClaim instanceof List<?> list) {
			return list.stream().map(String::valueOf).toList();
		}
		if (scopeClaim instanceof String str && !str.isBlank()) {
			return List.of(str.trim().split("\\s+"));
		}
		return List.of();
	}

	private static Map<String, Object> parseJson(String json) {
		return JSON_MAPPER.readValue(json, MAP_TYPE);
	}

	private static void assertStrictCspMarkup(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find())
				.as("Expected zero inline <script> tags")
				.isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find())
				.as("Expected zero inline on*= event handlers")
				.isFalse();
	}

}
