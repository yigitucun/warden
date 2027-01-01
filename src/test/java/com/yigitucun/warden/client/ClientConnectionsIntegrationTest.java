package com.yigitucun.warden.client;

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

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.attackprotection.application.ClientKeyResolver;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.idp.application.ExternalOAuthClient;
import com.yigitucun.warden.idp.application.ExternalUserProfile;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpService;
import com.yigitucun.warden.mfa.application.TotpSetupData;
import com.yigitucun.warden.passkey.TestSoftwareAuthenticator;
import com.yigitucun.warden.passkey.infrastructure.UserPasskeyHandleRepository;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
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
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.web.savedrequest.DefaultSavedRequest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class ClientConnectionsIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Conn-Password-123!";
	private static final String USER_PASSWORD = "User-Conn-Password-123!";
	private static final String DEFAULT_RP_ID = "localhost";
	private static final String DEFAULT_ORIGIN = "http://localhost:8080";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final Pattern INLINE_SCRIPT_PATTERN =
			Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN =
			Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

	@MockitoBean
	private ExternalOAuthClient externalOAuthClient;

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
	private ClientConnectionService clientConnectionService;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private TotpMfaService totpMfaService;

	@Autowired
	private TotpService totpService;

	@Autowired
	private UserPasskeyHandleRepository handleRepository;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private OAuth2Client webClient;
	private OAuth2ClientWithSecret m2mClient;
	private IdentityProvider googleIdp;
	private IdentityProvider githubIdp;
	private IdentityProvider disabledIdp;
	private IdentityProvider globexIdp;

	@BeforeEach
	void setUp() {
		reset(this.externalOAuthClient);
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(
						this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.realmService.updateSelfServiceSettings(this.acmeRealm.id(), true, false, true);
		this.acmeRealm = this.realmService.getById(this.acmeRealm.id());

		this.globexRealm = this.realmService.create("globex", "Globex Inc");

		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), USER_PASSWORD);

		this.webClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-web",
				new OAuth2ClientSettings(
						"Acme Web",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of("https://app.acme.test/callback"),
						List.of(),
						List.of("openid", "profile", "email"),
						true,
						false,
						900,
						3600
				)
		).client();

		this.m2mClient = this.clientService.create(
				this.acmeRealm.id(),
				"acme-m2m",
				new OAuth2ClientSettings(
						"Acme M2M",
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

		this.googleIdp = this.identityProviderService.create(
				this.acmeRealm.id(), IdentityProviderPreset.GOOGLE, "google", "Google", true,
				"google-cid", "google-secret-123", null, null, null, null, null,
				"openid email profile", null, null, null, true);
		this.githubIdp = this.identityProviderService.create(
				this.acmeRealm.id(), IdentityProviderPreset.GITHUB, "github", "GitHub", true,
				"github-cid", "github-secret-123", null, null, null, null, null,
				"read:user user:email", null, null, null, true);
		this.disabledIdp = this.identityProviderService.create(
				this.acmeRealm.id(), IdentityProviderPreset.DISCORD, "discord", "Discord", false,
				"discord-cid", "discord-secret-123", null, null, null, null, null,
				"identify email", null, null, null, true);
		this.globexIdp = this.identityProviderService.create(
				this.globexRealm.id(), IdentityProviderPreset.GOOGLE, "google", "Globex Google", true,
				"globex-cid", "globex-secret-123", null, null, null, null, null,
				"openid email profile", null, null, null, true);
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM security_metric_buckets WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_client_connections WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM realm_identity_providers WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", realm.id()).update();
				this.userService.findAllByRealm(realm.id()).forEach(user -> {
					this.credentialService.deleteAllForUser(realm.id(), user.id());
					this.userService.delete(realm.id(), user.id());
				});
				this.realmService.delete(realm.id());
			}
		}
		this.userService.findAllByRealm(this.masterRealm.id()).forEach(user -> {
			this.credentialService.deleteAllForUser(this.masterRealm.id(), user.id());
			this.userService.delete(this.masterRealm.id(), user.id());
		});
		this.roleRepository.deleteAll();
	}

	@Test
	void defaultBehaviorAndDirectLoginIgnoreClientToggles() throws Exception {
		// Default (no override rows): login page shows password, passkey, google, github (not disabled discord)
		Cookie oauthCookie = startOAuth2AuthorizeSession("acme", "acme-web");
		this.mockMvc.perform(get("/realms/acme/login").cookie(oauthCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"password\"")))
				.andExpect(content().string(containsString("/realms/acme/forgot-password")))
				.andExpect(content().string(containsString("/realms/acme/register")))
				.andExpect(content().string(containsString("data-passkey-login-btn")))
				.andExpect(content().string(containsString("/realms/acme/broker/google/login")))
				.andExpect(content().string(containsString("/realms/acme/broker/github/login")))
				.andExpect(content().string(not(containsString("/realms/acme/broker/discord/login"))));

		// Disable password, passkey, and github for acme-web (leave only google enabled)
		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(),
				this.webClient.id(),
				false,
				false,
				Map.of(this.googleIdp.id(), true, this.githubIdp.id(), false),
				true
		);

		// OAuth2 login page shows ONLY Google (hides password form, forgot-password, signup, passkey, github)
		this.mockMvc.perform(get("/realms/acme/login").cookie(oauthCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("id=\"password\""))))
				.andExpect(content().string(not(containsString("/realms/acme/forgot-password"))))
				.andExpect(content().string(not(containsString("/realms/acme/register"))))
				.andExpect(content().string(not(containsString("data-passkey-login-btn"))))
				.andExpect(content().string(not(containsString("/realms/acme/broker/github/login"))))
				.andExpect(content().string(containsString("/realms/acme/broker/google/login")));

		// Direct login (no OAuth2 SavedRequest) STILL shows everything and allows password login
		this.mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"password\"")))
				.andExpect(content().string(containsString("data-passkey-login-btn")))
				.andExpect(content().string(containsString("/realms/acme/broker/github/login")))
				.andExpect(content().string(containsString("/realms/acme/broker/google/login")));

		this.mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("alice"));
	}

	@Test
	void runtimeZeroEffectiveConnectionsRendersCleanAlertWithout500() throws Exception {
		// Leave only Google enabled for acme-web
		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(),
				this.webClient.id(),
				false,
				false,
				Map.of(this.googleIdp.id(), true, this.githubIdp.id(), false),
				true
		);

		// Later disable Google at realm level
		this.identityProviderService.setEnabled(this.acmeRealm.id(), this.googleIdp.id(), false);

		Cookie oauthCookie = startOAuth2AuthorizeSession("acme", "acme-web");
		this.mockMvc.perform(get("/realms/acme/login").cookie(oauthCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("No sign-in methods available")))
				.andExpect(content().string(not(containsString("id=\"password\""))))
				.andExpect(content().string(not(containsString("data-passkey-login-btn"))))
				.andExpect(content().string(not(containsString("/realms/acme/broker/google/login"))));
	}

	@Test
	void passwordLoginBlockedServerSideWhenDisabledForPendingOAuth2Client() throws Exception {
		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(),
				this.webClient.id(),
				false,
				true,
				Map.of(),
				true
		);

		Cookie oauthCookie = startOAuth2AuthorizeSession("acme", "acme-web");
		this.mockMvc.perform(post("/realms/acme/login")
						.cookie(oauthCookie)
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error=connection_disabled"))
				.andExpect(unauthenticated());

		this.mockMvc.perform(get("/realms/acme/login?error=connection_disabled").cookie(oauthCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("This sign-in method is not enabled for this application.")));

		// Matrix parameter on POST /realms/acme/login is rejected by StrictHttpFirewall (400) before auth
		this.mockMvc.perform(post("/realms/acme/login;jsessionid=fake")
						.cookie(oauthCookie)
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().isBadRequest())
				.andExpect(unauthenticated());
	}

	@Test
	void clientKeyResolverNormalizesTrailingSlashEncodingCaseAndMatrixParams() {
		for (String targetPath : List.of(
				"/realms/acme/oauth2/authorize/",
				"/realms/acme/oauth2/%61uthorize",
				"/realms/ACME/oauth2/authorize",
				"/realms/acme/oauth2/authorize;jsessionid=abc"
		)) {
			MockHttpServletRequest saved = new MockHttpServletRequest("GET", targetPath);
			saved.setScheme("http");
			saved.setServerName("localhost");
			saved.setServerPort(80);
			saved.setRequestURI(targetPath);
			saved.setQueryString("client_id=acme-web&response_type=code");
			saved.setParameter("client_id", "acme-web");
			saved.setParameter("response_type", "code");

			MockHttpSession session = new MockHttpSession();
			MockHttpServletRequest req = new MockHttpServletRequest("GET", "/realms/acme/login");
			session.setAttribute("SPRING_SECURITY_SAVED_REQUEST",
					new DefaultSavedRequest(saved, "continue"));
			req.setSession(session);

			assertThat(ClientKeyResolver.resolvePendingOAuth2ClientId(req, "acme"))
					.as("Expected pending client_id for targetPath=%s", targetPath)
					.isEqualTo("acme-web");
		}
	}

	@Test
	void passkeyPrimaryLoginBlockedWhilePasswordAndTotpMfaSucceeds() throws Exception {
		// Register a passkey for alice via direct login
		Cookie directSession = loginUser("acme", "alice", USER_PASSWORD);
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		MvcResult regOpts = this.mockMvc.perform(post("/realms/acme/account/passkeys/options")
						.cookie(directSession)
						.with(csrf()))
				.andExpect(status().isOk())
				.andReturn();
		String regChallenge = JSON_MAPPER.readTree(regOpts.getResponse().getContentAsString()).get("challenge").asString();
		String regCredJson = authenticator.createRegistrationResponseJson(DEFAULT_RP_ID, DEFAULT_ORIGIN, regChallenge, true);
		String regPayload = JSON_MAPPER.writeValueAsString(Map.of(
				"credential", JSON_MAPPER.readTree(regCredJson),
				"label", "Test Key"
		));
		this.mockMvc.perform(post("/realms/acme/account/passkeys")
						.cookie(directSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content(regPayload))
				.andExpect(status().isCreated());

		// Also enable TOTP MFA for alice (save returned recovery codes so 2nd-factor test never collides with same 30s TOTP step)
		TotpSetupData setup = this.totpMfaService.beginEnrollment(this.acmeRealm, this.alice);
		String code = this.totpService.generateCurrentCode(setup.base32Secret(), Instant.now());
		List<String> recoveryCodes = this.totpMfaService.confirmEnrollment(this.acmeRealm.id(), this.alice.id(), code);

		// Disable PASSKEY (keep PASSWORD enabled) for acme-web
		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(),
				this.webClient.id(),
				true,
				false,
				Map.of(),
				true
		);

		// Passkey primary login OPTIONS blocked with 403
		Cookie oauthCookie = startOAuth2AuthorizeSession("acme", "acme-web");
		this.mockMvc.perform(post("/realms/acme/login/passkey/options")
						.cookie(oauthCookie)
						.with(csrf()))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.message").value("Passkey sign-in is not enabled for this application"));

		// Mid-flight disable test: start options while allowed, then disable before verify
		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(), this.webClient.id(), true, true, Map.of(), true);
		MvcResult allowedOpts = this.mockMvc.perform(post("/realms/acme/login/passkey/options")
						.cookie(oauthCookie)
						.with(csrf()))
				.andExpect(status().isOk())
				.andReturn();
		Cookie optsCookie = allowedOpts.getResponse().getCookie("SESSION");
		Cookie activePasskeyCookie = optsCookie != null ? optsCookie : oauthCookie;
		String loginChallenge = JSON_MAPPER.readTree(allowedOpts.getResponse().getContentAsString())
				.get("challenge").asString();
		byte[] handle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow().userHandle();
		String assertionJson = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, loginChallenge, handle, true, 1L);

		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(), this.webClient.id(), true, false, Map.of(), true);
		this.mockMvc.perform(post("/realms/acme/login/passkey/verify")
						.cookie(activePasskeyCookie)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content(assertionJson))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.redirectUrl").value("/realms/acme/login?error=connection_disabled"))
				.andExpect(unauthenticated());

		// Password + TOTP/recovery 2FA STILL succeeds for the same client!
		Cookie mfaCookie = startOAuth2AuthorizeSession("acme", "acme-web");
		MvcResult passwordLoginResult = this.mockMvc.perform(post("/realms/acme/login")
						.cookie(mfaCookie)
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login/mfa"))
				.andReturn();

		Cookie rotatedMfaCookie = passwordLoginResult.getResponse().getCookie("SESSION");
		Cookie activeMfaCookie = rotatedMfaCookie != null ? rotatedMfaCookie : mfaCookie;
		String mfaCode = recoveryCodes.getFirst();
		MvcResult mfaResult = this.mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(activeMfaCookie)
						.with(csrf())
						.param("code", mfaCode))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("alice"))
				.andReturn();
		assertThat(mfaResult.getResponse().getRedirectedUrl()).contains("/realms/acme/oauth2/authorize");
	}

	@Test
	void idpEnforcedAtInitiationAndMidFlightCallbackAndRealmDisabledCannotBeBypassed() throws Exception {
		// Disable GitHub for acme-web; keep Google enabled; mark Discord enabled at client level (but disabled in realm)
		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(),
				this.webClient.id(),
				true,
				true,
				Map.of(this.googleIdp.id(), true, this.githubIdp.id(), false, this.disabledIdp.id(), true),
				true
		);

		// 1. Disabled IdP blocked at initiation
		Cookie blockedCookie = startOAuth2AuthorizeSession("acme", "acme-web");
		this.mockMvc.perform(get("/realms/acme/broker/github/login").cookie(blockedCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error=connection_disabled"))
				.andExpect(unauthenticated());

		// 2. Realm-disabled IdP cannot be bypassed even with client override = true
		this.mockMvc.perform(get("/realms/acme/broker/discord/login").cookie(blockedCookie))
				.andExpect(status().isNotFound());

		// 3. Mid-flight policy change: initiate Google while allowed, disable Google before callback
		Cookie midFlightCookie = startOAuth2AuthorizeSession("acme", "acme-web");
		MvcResult initResult = this.mockMvc.perform(get("/realms/acme/broker/google/login").cookie(midFlightCookie))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie initSessionCookie = initResult.getResponse().getCookie("SESSION");
		Cookie activeMidFlightCookie = initSessionCookie != null ? initSessionCookie : midFlightCookie;
		String redirectLocation = initResult.getResponse().getRedirectedUrl();
		assertThat(redirectLocation).isNotNull();
		String state = extractQueryParam(redirectLocation, "state");
		assertThat(state).isNotBlank();

		// Disable Google mid-flight
		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(),
				this.webClient.id(),
				true,
				true,
				Map.of(this.googleIdp.id(), false),
				false
		);

		this.mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(activeMidFlightCookie)
						.param("code", "fake-code")
						.param("state", state))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error=connection_disabled"))
				.andExpect(unauthenticated());

		// ExternalOAuthClient must NEVER have been invoked for the blocked callback!
		verifyNoInteractions(this.externalOAuthClient);

		// 4. Happy path: re-enable Google and verify SavedRequest survives the external redirect cleanly
		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(),
				this.webClient.id(),
				true,
				true,
				Map.of(this.googleIdp.id(), true),
				false
		);
		when(this.externalOAuthClient.exchangeCodeForProfile(any(), anyString(), anyString(), anyString(), any(), any()))
				.thenReturn(new ExternalUserProfile("sub-1", "fed-user@acme.test", true, "Fed", "User", "feduser"));

		Cookie happyCookie = startOAuth2AuthorizeSession("acme", "acme-web");
		MvcResult happyInit = this.mockMvc.perform(get("/realms/acme/broker/google/login").cookie(happyCookie))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie happyInitCookie = happyInit.getResponse().getCookie("SESSION");
		Cookie activeHappyCookie = happyInitCookie != null ? happyInitCookie : happyCookie;
		String happyState = extractQueryParam(happyInit.getResponse().getRedirectedUrl(), "state");
		assertThat(happyState).isNotBlank();

		MvcResult happyCallback = this.mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(activeHappyCookie)
						.param("code", "valid-code")
						.param("state", happyState))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("feduser"))
				.andReturn();
		assertThat(happyCallback.getResponse().getRedirectedUrl()).contains("/realms/acme/oauth2/authorize");
	}

	@Test
	void clientCredentialsFlowUnaffectedByConnectionToggles() throws Exception {
		// Disable password & passkey on M2M client (leave google enabled to satisfy validation)
		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(),
				this.m2mClient.client().id(),
				false,
				false,
				Map.of(this.googleIdp.id(), true, this.githubIdp.id(), false),
				true
		);

		this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic(this.m2mClient.client().clientId(), this.m2mClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.access_token").isNotEmpty());
	}

	@Test
	void restApiValidationAuditExportImportAndCascadeDeleteWork() throws Exception {
		String apiToken = obtainAdminApiToken();

		// GET defaults
		this.mockMvc.perform(get("/api/v1/realms/acme/clients/acme-web/connections")
						.header("Authorization", "Bearer " + apiToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.clientId").value("acme-web"))
				.andExpect(jsonPath("$.password.effectiveEnabled").value(true))
				.andExpect(jsonPath("$.passkey.effectiveEnabled").value(true))
				.andExpect(jsonPath("$.identityProviders.length()").value(3));

		// PUT disabling all realm-enabled connections -> 422
		String disableAllJson = JSON_MAPPER.writeValueAsString(Map.of(
				"passwordEnabled", false,
				"passkeyEnabled", false,
				"identityProviders", List.of(
						Map.of("alias", "google", "enabled", false),
						Map.of("alias", "github", "enabled", false),
						Map.of("alias", "discord", "enabled", true)
				)
		));
		this.mockMvc.perform(put("/api/v1/realms/acme/clients/acme-web/connections")
						.header("Authorization", "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content(disableAllJson))
				.andExpect(status().isUnprocessableContent());

		// Cross-realm IdP UUID -> 422
		String crossRealmJson = JSON_MAPPER.writeValueAsString(Map.of(
				"identityProviders", List.of(Map.of("idpId", this.globexIdp.id().toString(), "enabled", false))
		));
		this.mockMvc.perform(patch("/api/v1/realms/acme/clients/acme-web/connections")
						.header("Authorization", "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content(crossRealmJson))
				.andExpect(status().isUnprocessableContent());

		// Valid PATCH
		String patchJson = JSON_MAPPER.writeValueAsString(Map.of(
				"passwordEnabled", false,
				"identityProviders", List.of(Map.of("alias", "github", "enabled", false))
		));
		this.mockMvc.perform(patch("/api/v1/realms/acme/clients/acme-web/connections")
						.header("Authorization", "Bearer " + apiToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content(patchJson))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.password.clientEnabled").value(false))
				.andExpect(jsonPath("$.passkey.clientEnabled").value(true));

		// Audit entry recorded
		List<AuditLog> auditLogs = this.auditLogService
				.findPageByRealm(this.acmeRealm.id(), AuditAction.CLIENT_CONNECTIONS_UPDATED.name(), 0, 10)
				.items();
		assertThat(auditLogs).hasSize(1);

		// Export JSON & YAML round-trip preserves acme-web overrides and omits connections for untouched acme-m2m
		RealmConfigDocument exportedDoc = this.realmExportService.exportDocument(this.acmeRealm.id());
		RealmConfigDocument.ClientConfig webExport = exportedDoc.realm().clients().stream()
				.filter(c -> "acme-web".equals(c.clientId())).findFirst().orElseThrow();
		assertThat(webExport.connections()).isNotNull();
		assertThat(webExport.connections().passwordEnabled()).isFalse();
		assertThat(webExport.connections().passkeyEnabled()).isTrue();
		assertThat(webExport.connections().disabledIdentityProviders()).containsExactly("github");

		RealmConfigDocument.ClientConfig m2mExport = exportedDoc.realm().clients().stream()
				.filter(c -> "acme-m2m".equals(c.clientId())).findFirst().orElseThrow();
		assertThat(m2mExport.connections()).isNull();

		String exportedYaml = this.realmExportService.export(this.acmeRealm.id(), RealmExportFormat.YAML);
		String clonedYaml = exportedYaml
				.replace("slug: acme", "slug: acme-clone")
				.replace("- alias: discord", "- alias: discord\n    clientSecret: \"${WARDEN_IMPORT_SECRET_IDP}\"")
				.replace("- alias: github", "- alias: github\n    clientSecret: \"${WARDEN_IMPORT_SECRET_IDP}\"")
				.replace("- alias: google", "- alias: google\n    clientSecret: \"${WARDEN_IMPORT_SECRET_IDP}\"");
		this.realmImportService.importConfig(
				clonedYaml,
				RealmExportFormat.YAML,
				RealmImportStrategy.CREATE_ONLY,
				name -> "WARDEN_IMPORT_SECRET_IDP".equals(name) ? "cloned-secret-xyz" : null
		);
		Realm clonedRealm = this.realmService.getByName("acme-clone");
		OAuth2Client clonedWeb = this.clientService.findByClientId(clonedRealm.id(), "acme-web").orElseThrow();
		var clonedView = this.clientConnectionService.getClientConnectionsView(clonedRealm.id(), clonedWeb.id());
		assertThat(clonedView.passwordClientEnabled()).isFalse();
		assertThat(clonedView.passkeyClientEnabled()).isTrue();
		assertThat(clonedView.identityProviders())
				.filteredOn(v -> "github".equals(v.provider().alias()))
				.first()
				.extracting(v -> v.clientEnabled())
				.isEqualTo(false);

		// Deleting IdP cascades cleanly without breaking Connections tab
		this.identityProviderService.delete(this.acmeRealm.id(), this.githubIdp.id());
		Cookie adminSession = loginAsAdmin();
		this.mockMvc.perform(get("/admin/realms/acme/clients/" + this.webClient.id())
						.cookie(adminSession)
						.param("tab", "connections"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Google")))
				.andExpect(content().string(not(containsString("GitHub"))));
	}

	@Test
	void adminUiConnectionsTabSupportsHtmxSaveValidationAndStrictCsp() throws Exception {
		Cookie adminSession = loginAsAdmin();

		MvcResult pageResult = this.mockMvc.perform(get("/admin/realms/acme/clients/" + this.webClient.id())
						.cookie(adminSession)
						.param("tab", "connections"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-variant=\"line\"")))
				.andExpect(content().string(containsString("hx-boost=\"true\"")))
				.andExpect(content().string(containsString("?tab=settings")))
				.andExpect(content().string(containsString("?tab=urls")))
				.andExpect(content().string(containsString("?tab=credentials")))
				.andExpect(content().string(containsString("?tab=api-access")))
				.andExpect(content().string(containsString("?tab=connections")))
				.andExpect(content().string(containsString("Disabled in realm")))
				.andExpect(content().string(containsString("id=\"connections-social-section\"")))
				.andExpect(content().string(containsString("id=\"connections-enterprise-section\"")))
				.andExpect(content().string(containsString("No enterprise providers configured")))
				.andReturn();
		assertStrictCspMarkup(pageResult.getResponse().getContentAsString());

		// Adding an enterprise OIDC provider renders it under Enterprise section
		IdentityProvider oktaIdp = this.identityProviderService.create(
				this.acmeRealm.id(), IdentityProviderPreset.OIDC, "acme-sso", "Acme SSO", true,
				"sso-cid", "sso-secret-123", "https://idp.acme.test",
				"https://idp.acme.test/auth", "https://idp.acme.test/token",
				"https://idp.acme.test/userinfo", "https://idp.acme.test/jwks",
				"openid email profile", "sub", "email", "name", true);
		MvcResult withEnterprise = this.mockMvc.perform(get("/admin/realms/acme/clients/" + this.webClient.id())
						.cookie(adminSession)
						.param("tab", "connections"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Acme SSO")))
				.andExpect(content().string(not(containsString("No enterprise providers configured"))))
				.andReturn();
		String enterpriseHtml = withEnterprise.getResponse().getContentAsString();
		assertThat(enterpriseHtml.indexOf("id=\"connections-social-section\""))
				.isLessThan(enterpriseHtml.indexOf("Google"));
		assertThat(enterpriseHtml.indexOf("id=\"connections-enterprise-section\""))
				.isLessThan(enterpriseHtml.indexOf("Acme SSO"));
		assertStrictCspMarkup(enterpriseHtml);
		this.identityProviderService.delete(this.acmeRealm.id(), oktaIdp.id());

		// HTMX save disabling all realm-enabled connections -> 422 inline alert
		MvcResult errorResult = this.mockMvc.perform(post("/admin/realms/acme/clients/" + this.webClient.id() + "/connections")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("passkeyEditable", "true")
						.param("submittedIdpIds", this.googleIdp.id().toString(), this.githubIdp.id().toString()))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("At least one realm-enabled connection must remain enabled")))
				.andReturn();
		assertStrictCspMarkup(errorResult.getResponse().getContentAsString());

		// HTMX save leaving only Google enabled -> 200
		MvcResult saveResult = this.mockMvc.perform(post("/admin/realms/acme/clients/" + this.webClient.id() + "/connections")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("passkeyEditable", "true")
						.param("submittedIdpIds", this.googleIdp.id().toString(), this.githubIdp.id().toString())
						.param("enabledIdpIds", this.googleIdp.id().toString()))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Client connections updated.")))
				.andReturn();
		assertStrictCspMarkup(saveResult.getResponse().getContentAsString());
	}

	private Cookie startOAuth2AuthorizeSession(String realmName, String clientId) throws Exception {
		String codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
		String codeChallenge = Base64.getUrlEncoder().withoutPadding()
				.encodeToString(MessageDigest.getInstance("SHA-256")
						.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII)));
		MvcResult unauthAuthorize = this.mockMvc.perform(get("/realms/" + realmName + "/oauth2/authorize")
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", clientId)
						.queryParam("redirect_uri", "https://app.acme.test/callback")
						.queryParam("scope", "openid")
						.queryParam("state", "test-state")
						.queryParam("code_challenge", codeChallenge)
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/" + realmName + "/login"))
				.andReturn();
		Cookie sessionCookie = unauthAuthorize.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private Cookie loginUser(String realm, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realm + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie session = result.getResponse().getCookie("SESSION");
		assertThat(session).isNotNull();
		return session;
	}

	private Cookie loginAsAdmin() throws Exception {
		return loginUser("master", "admin", ADMIN_PASSWORD);
	}

	private String obtainAdminApiToken() throws Exception {
		MvcResult tokenResult = this.mockMvc.perform(post("/realms/acme/oauth2/token")
						.with(httpBasic(this.m2mClient.client().clientId(), this.m2mClient.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode body = JSON_MAPPER.readTree(tokenResult.getResponse().getContentAsString());
		return body.get("access_token").asString();
	}

	private static String extractQueryParam(String url, String name) {
		String query = URI.create(url).getRawQuery();
		if (query == null) {
			return null;
		}
		for (String part : query.split("&")) {
			String[] kv = part.split("=", 2);
			if (kv.length == 2 && name.equals(kv[0])) {
				return URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
			}
		}
		return null;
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
