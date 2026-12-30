package com.yigitucun.warden.idp;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminService;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.idp.application.ExternalOAuthClient;
import com.yigitucun.warden.idp.application.ExternalUserProfile;
import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.realmconfig.application.RealmConfigDocument;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realmconfig.application.RealmImportService;
import com.yigitucun.warden.realmconfig.application.RealmImportStrategy;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.AccountLinkingMode;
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
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AccountLinkingIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "Strong-Account-Password-123!";
	private static final String GOOGLE_SECRET = "google-linking-secret-v1";
	private static final String GITHUB_SECRET = "github-linking-secret-v1";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN = Pattern.compile("\\bon[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_PATTERN = Pattern.compile("\\bstyle\\s*=", Pattern.CASE_INSENSITIVE);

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
	private FederatedIdentityService federatedIdentityService;

	@Autowired
	private DelegatedRealmAdminService delegatedRealmAdminService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private RealmImportService realmImportService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private ExternalOAuthClient externalOAuthClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User superAdmin;
	private User realmViewerUser;
	private IdentityProvider google;
	private IdentityProvider github;

	@BeforeEach
	void setUp() {
		reset(externalOAuthClient);
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		superAdmin = userService.findByUsername(masterRealm.id(), "superadmin")
				.orElseGet(() -> userService.create(masterRealm.id(), "superadmin", "superadmin@master.test", "Super", "Admin"));
		userService.unlock(masterRealm.id(), superAdmin.id());
		credentialService.setPassword(masterRealm.id(), superAdmin.id(), PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), superAdmin.id(), adminRole.id());

		realmViewerUser = userService.create(masterRealm.id(), "acmeviewer", "viewer@master.test", "Acme", "Viewer");
		credentialService.setPassword(masterRealm.id(), realmViewerUser.id(), PASSWORD);

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");

		delegatedRealmAdminService.grant(
				acmeRealm.id(), realmViewerUser.id(), DelegatedAdminAccessLevel.REALM_VIEWER, superAdmin.id());

		google = identityProviderService.create(
				acmeRealm.id(), IdentityProviderType.GOOGLE, "Google", true,
				"acme-google-id", GOOGLE_SECRET, "openid email profile", true);
		github = identityProviderService.create(
				acmeRealm.id(), IdentityProviderType.GITHUB, "GitHub", true,
				"acme-github-id", GITHUB_SECRET, "read:user user:email", true);

		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM user_passkeys").update();
		jdbcClient.sql("DELETE FROM user_federated_identities").update();
		jdbcClient.sql("DELETE FROM realm_identity_providers").update();
		jdbcClient.sql("DELETE FROM delegated_realm_admins").update();
		jdbcClient.sql("DELETE FROM oauth2_clients").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		jdbcClient.sql("DELETE FROM user_roles").update();
		jdbcClient.sql("DELETE FROM roles").update();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				userService.findAllByRealm(realm.id()).forEach(user -> {
					credentialService.deleteAllForUser(realm.id(), user.id());
					userService.delete(realm.id(), user.id());
				});
				realmService.delete(realm.id());
			}
		}
		userService.findAllByRealm(masterRealm.id()).forEach(user -> {
			credentialService.deleteAllForUser(masterRealm.id(), user.id());
			userService.delete(masterRealm.id(), user.id());
		});
	}

	@Test
	void authenticatedUserLinksMultipleProvidersAndSignsInToSameAccount() throws Exception {
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Local");
		credentialService.setPassword(acmeRealm.id(), alice.id(), PASSWORD);

		Cookie aliceSession = login("acme", "alice");

		// Account Portal renders Connected Accounts section with Connect buttons and strict CSP
		String accountHtml = mockMvc.perform(get("/realms/acme/account").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Connected Accounts")))
				.andExpect(content().string(containsString("/realms/acme/account/identities/" + google.id() + "/link")))
				.andExpect(content().string(containsString("/realms/acme/account/identities/" + github.id() + "/link")))
				.andReturn().getResponse().getContentAsString();
		assertStrictCspMarkup(accountHtml);

		// Link Google via CSRF-protected POST
		MvcResult initGoogleLink = mockMvc.perform(
						post("/realms/acme/account/identities/" + google.id() + "/link")
								.cookie(aliceSession)
								.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		aliceSession = latestCookie(initGoogleLink, aliceSession);
		Map<String, String> googleParams = parseQuery(URI.create(initGoogleLink.getResponse().getRedirectedUrl()));

		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class),
				eq(GOOGLE_SECRET),
				eq("google-link-code"),
				eq("http://localhost/realms/acme/broker/google/callback"),
				eq(googleParams.get("nonce")),
				any()
		)).thenReturn(new ExternalUserProfile(
				"google-sub-alice-1",
				"alice.google@gmail.com",
				true,
				"Alice",
				"Google",
				"alice.g"
		));

		mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(aliceSession)
						.param("code", "google-link-code")
						.param("state", googleParams.get("state")))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account?tab=general&linkStatus=linked&linkProvider=google"));

		// Attempting to link Google a second time returns 409 Conflict
		mockMvc.perform(post("/realms/acme/account/identities/" + google.id() + "/link")
						.cookie(aliceSession)
						.with(csrf()))
				.andExpect(status().isConflict());

		// Link GitHub as second provider
		MvcResult initGithubLink = mockMvc.perform(
						post("/realms/acme/account/identities/" + github.id() + "/link")
								.cookie(aliceSession)
								.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		aliceSession = latestCookie(initGithubLink, aliceSession);
		Map<String, String> githubParams = parseQuery(URI.create(initGithubLink.getResponse().getRedirectedUrl()));

		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class),
				eq(GITHUB_SECRET),
				eq("github-link-code"),
				eq("http://localhost/realms/acme/broker/github/callback"),
				eq(null),
				any()
		)).thenReturn(new ExternalUserProfile(
				"gh-id-alice-2",
				"alice.gh@example.com",
				true,
				"Alice",
				"GitHub",
				"alice-octo"
		));

		mockMvc.perform(get("/realms/acme/broker/github/callback")
						.cookie(aliceSession)
						.param("code", "github-link-code")
						.param("state", githubParams.get("state")))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account?tab=general&linkStatus=linked&linkProvider=github"));

		List<FederatedIdentity> links = federatedIdentityService.findAllByUser(acmeRealm.id(), alice.id());
		assertThat(links).hasSize(2);
		assertThat(links)
				.extracting(FederatedIdentity::externalUsername)
				.containsExactlyInAnyOrder("alice.g", "alice-octo");

		// Sign in fresh using Google -> resolves to SAME Alice user_id
		MvcResult loginGoogle = mockMvc.perform(get("/realms/acme/broker/google/login"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie loginSession = loginGoogle.getResponse().getCookie("SESSION");
		Map<String, String> loginGoogleParams = parseQuery(URI.create(loginGoogle.getResponse().getRedirectedUrl()));
		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class), eq(GOOGLE_SECRET), eq("google-login-code"), anyString(), any(), any()))
				.thenReturn(new ExternalUserProfile("google-sub-alice-1", "alice.google@gmail.com", true, "Alice", "Google", "alice.g"));
		mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(loginSession)
						.param("code", "google-login-code")
						.param("state", loginGoogleParams.get("state")))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("alice"));

		// Verify audit logs recorded FEDERATED_IDENTITY_LINKED without secrets
		List<AuditLog> linkedLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.FEDERATED_IDENTITY_LINKED.name(), 0, 10)
				.items();
		assertThat(linkedLogs).hasSize(2);
		assertThat(linkedLogs)
				.extracting(AuditLog::details)
				.allMatch(d -> d != null && !d.contains(GOOGLE_SECRET) && !d.contains(GITHUB_SECRET));
		assertThat(userService.findAllByRealm(acmeRealm.id())).hasSize(1);
	}

	@Test
	void rejectsLinkCallbackOnSessionMismatchOrUnauthenticatedReplay() throws Exception {
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "One");
		credentialService.setPassword(acmeRealm.id(), alice.id(), PASSWORD);
		User bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Two");
		credentialService.setPassword(acmeRealm.id(), bob.id(), PASSWORD);

		Cookie aliceSession = login("acme", "alice");
		Cookie bobSession = login("acme", "bob");

		MvcResult initLink = mockMvc.perform(
						post("/realms/acme/account/identities/" + google.id() + "/link")
								.cookie(aliceSession)
								.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		aliceSession = latestCookie(initLink, aliceSession);
		String linkState = parseQuery(URI.create(initLink.getResponse().getRedirectedUrl())).get("state");

		// 1. Replay by unauthenticated client is rejected
		mockMvc.perform(get("/realms/acme/broker/google/callback")
						.param("code", "stolen-code")
						.param("state", linkState))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());

		// 2. Replay by a DIFFERENT authenticated user session (Bob) is rejected
		mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(bobSession)
						.param("code", "stolen-code")
						.param("state", linkState))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"));

		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), alice.id())).isEmpty();
		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), bob.id())).isEmpty();

		// 3. Same session cookie switched to Bob (Alice logs out, Bob logs in reusing session id) is rejected
		MvcResult initLink2 = mockMvc.perform(
						post("/realms/acme/account/identities/" + google.id() + "/link")
								.cookie(aliceSession)
								.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		String linkState2 = parseQuery(URI.create(initLink2.getResponse().getRedirectedUrl())).get("state");
		// Manually overwrite only SecurityContext in DB session or verify via direct session mismatch:
		// Re-authenticating with a different user in MockMvc simulates account switch inside same session.
		Cookie switchedSession = latestCookie(initLink2, aliceSession);
		mockMvc.perform(post("/realms/acme/login")
						.cookie(switchedSession)
						.with(csrf())
						.param("username", "bob")
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection());
		// Session fixation protection rotates session, so the old cookie is invalidated -> also rejected!
		mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(switchedSession)
						.param("code", "stolen-code")
						.param("state", linkState2))
				.andExpect(status().is3xxRedirection());

		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), alice.id())).isEmpty();
		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), bob.id())).isEmpty();
	}

	@Test
	void rejectsLinkingExternalIdentityAlreadyOwnedByAnotherUser() throws Exception {
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "One");
		credentialService.setPassword(acmeRealm.id(), alice.id(), PASSWORD);
		User bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Two");
		credentialService.setPassword(acmeRealm.id(), bob.id(), PASSWORD);

		FederatedIdentity aliceGoogle = federatedIdentityService.linkIdentity(
				acmeRealm.id(), alice.id(), google.id(), "shared-google-sub", "alice@gmail.com", "aliceg");

		Cookie bobSession = login("acme", "bob");
		MvcResult initBobLink = mockMvc.perform(
						post("/realms/acme/account/identities/" + google.id() + "/link")
								.cookie(bobSession)
								.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		bobSession = latestCookie(initBobLink, bobSession);
		Map<String, String> params = parseQuery(URI.create(initBobLink.getResponse().getRedirectedUrl()));

		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class), eq(GOOGLE_SECRET), eq("bob-steal-code"), anyString(), any(), any()))
				.thenReturn(new ExternalUserProfile("shared-google-sub", "alice@gmail.com", true, "Bob", "Attacker", "bob"));

		mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(bobSession)
						.param("code", "bob-steal-code")
						.param("state", params.get("state")))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/account?tab=general&linkError=conflict_other_user"));

		// Alice's link remains intact; Bob gets nothing
		assertThat(federatedIdentityService.findByExternalIdentity(acmeRealm.id(), google.id(), "shared-google-sub"))
				.isPresent()
				.get()
				.extracting(FederatedIdentity::id, FederatedIdentity::userId)
				.containsExactly(aliceGoogle.id(), alice.id());
		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), bob.id())).isEmpty();
	}

	@Test
	void enforcesAntiLockoutGuardOnSelfServiceUnlink() throws Exception {
		// Create federated-only user (no password, no passkey, 1 linked provider)
		MvcResult initLogin = mockMvc.perform(get("/realms/acme/broker/google/login"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie session = initLogin.getResponse().getCookie("SESSION");
		Map<String, String> loginParams = parseQuery(URI.create(initLogin.getResponse().getRedirectedUrl()));

		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class), eq(GOOGLE_SECRET), eq("fed-only-code"), anyString(), any(), any()))
				.thenReturn(new ExternalUserProfile("fed-only-sub", "fedonly@acme.test", true, "Fed", "Only", "fedonly"));

		MvcResult callbackResult = mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(session)
						.param("code", "fed-only-code")
						.param("state", loginParams.get("state")))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("fedonly"))
				.andReturn();
		Cookie fedSession = latestCookie(callbackResult, session);

		User fedUser = userService.findByUsername(acmeRealm.id(), "fedonly").orElseThrow();
		FederatedIdentity googleLink = federatedIdentityService.findAllByUser(acmeRealm.id(), fedUser.id()).getFirst();

		// 1. Self-service unlink MUST fail with 422 when it is the sole sign-in method
		mockMvc.perform(post("/realms/acme/account/identities/" + googleLink.id() + "/unlink")
						.cookie(fedSession)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Cannot unlink your last remaining sign-in method")));
		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), fedUser.id())).hasSize(1);

		// 2. Adding a passkey unlocks self-service unlink
		UUID passkeyId = UUID.randomUUID();
		jdbcClient.sql("""
				INSERT INTO user_passkeys (id, realm_id, user_id, credential_id, public_key_cose, sign_count, created_at)
				VALUES (:id, :realmId, :userId, :credId, :pubKey, 0, :createdAt)
				""")
				.param("id", passkeyId)
				.param("realmId", acmeRealm.id())
				.param("userId", fedUser.id())
				.param("credId", new byte[] {1, 2, 3, 4})
				.param("pubKey", new byte[] {5, 6, 7, 8})
				.param("createdAt", java.sql.Timestamp.from(Instant.now()))
				.update();
		assertThat(federatedIdentityService.hasOtherAuthMethodExcluding(acmeRealm.id(), fedUser.id(), googleLink.id())).isTrue();

		// Remove passkey and verify linking a 2nd enabled IdP also unlocks self-service unlink
		jdbcClient.sql("DELETE FROM user_passkeys WHERE id = :id").param("id", passkeyId).update();
		assertThat(federatedIdentityService.hasOtherAuthMethodExcluding(acmeRealm.id(), fedUser.id(), googleLink.id())).isFalse();

		FederatedIdentity githubLink = federatedIdentityService.linkIdentity(
				acmeRealm.id(), fedUser.id(), github.id(), "fed-only-gh", "fedonly@acme.test", "fedonlygh");
		assertThat(federatedIdentityService.hasOtherAuthMethodExcluding(acmeRealm.id(), fedUser.id(), googleLink.id())).isTrue();

		// Unlink Google succeeds while GitHub remains
		mockMvc.perform(post("/realms/acme/account/identities/" + googleLink.id() + "/unlink")
						.cookie(fedSession)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Google has been disconnected")));

		// Now GitHub is the sole remaining method -> blocked again with 422
		mockMvc.perform(post("/realms/acme/account/identities/" + githubLink.id() + "/unlink")
						.cookie(fedSession)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isUnprocessableContent());

		// 3. Setting a local password unlocks self-service unlink of GitHub
		credentialService.setPassword(acmeRealm.id(), fedUser.id(), PASSWORD);
		mockMvc.perform(post("/realms/acme/account/identities/" + githubLink.id() + "/unlink")
						.cookie(fedSession)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("GitHub has been disconnected")));
		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), fedUser.id())).isEmpty();
	}

	@Test
	void enforcesManualOnlyAndVerifiedEmailAutoLinkingPolicies() throws Exception {
		User verifiedLocal = userService.create(acmeRealm.id(), "verifiedlocal", "verified@acme.test", "Ver", "User");
		userService.setEmailVerified(acmeRealm.id(), verifiedLocal.id(), true);
		credentialService.setPassword(acmeRealm.id(), verifiedLocal.id(), PASSWORD);

		User unverifiedLocal = userService.create(acmeRealm.id(), "unverifiedlocal", "unverified@acme.test", "Unv", "User");
		credentialService.setPassword(acmeRealm.id(), unverifiedLocal.id(), PASSWORD);

		// 1. Default MANUAL_ONLY: even verified upstream + verified local does NOT auto-link
		assertThat(acmeRealm.accountLinkingMode()).isEqualTo(AccountLinkingMode.MANUAL_ONLY);
		performBrokerLogin("google", "code-manual", new ExternalUserProfile(
				"g-verified-1", "verified@acme.test", true, "Ver", "User", "ver"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());
		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), verifiedLocal.id())).isEmpty();

		// Switch to VERIFIED_EMAIL_AUTO
		realmService.updateAccountLinkingSettings(acmeRealm.id(), AccountLinkingMode.VERIFIED_EMAIL_AUTO, true);

		// 2. Unverified upstream email NEVER auto-links
		performBrokerLogin("google", "code-unverified-upstream", new ExternalUserProfile(
				"g-unverified-up", "verified@acme.test", false, "Ver", "User", "ver"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());
		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), verifiedLocal.id())).isEmpty();

		// 3. Unverified local user NEVER auto-links even if upstream is verified
		performBrokerLogin("google", "code-unverified-local", new ExternalUserProfile(
				"g-verified-up-2", "unverified@acme.test", true, "Unv", "User", "unv"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());
		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), unverifiedLocal.id())).isEmpty();

		// 4. Both upstream AND local verified -> auto-links and logs in to existing local user
		performBrokerLogin("google", "code-both-verified", new ExternalUserProfile(
				"g-both-verified", "verified@acme.test", true, "Ver", "User", "ver"))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("verifiedlocal"));
		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), verifiedLocal.id())).hasSize(1);
		assertThat(auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.FEDERATED_IDENTITY_LINKED.name(), 0, 10).items())
				.anySatisfy(log -> assertThat(log.details()).contains("autoLinked=true"));
	}

	@Test
	void blocksSelfServiceEndpointsWhenRealmToggleIsDisabled() throws Exception {
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "One");
		credentialService.setPassword(acmeRealm.id(), alice.id(), PASSWORD);
		FederatedIdentity link = federatedIdentityService.linkIdentity(
				acmeRealm.id(), alice.id(), google.id(), "g-alice-off", "alice@gmail.com", "alice");

		realmService.updateAccountLinkingSettings(acmeRealm.id(), AccountLinkingMode.MANUAL_ONLY, false);

		Cookie aliceSession = login("acme", "alice");
		mockMvc.perform(post("/realms/acme/account/identities/" + github.id() + "/link")
						.cookie(aliceSession)
						.with(csrf()))
				.andExpect(status().isForbidden());
		mockMvc.perform(post("/realms/acme/account/identities/" + link.id() + "/unlink")
						.cookie(aliceSession)
						.with(csrf()))
				.andExpect(status().isForbidden());

		// Account Portal shows managed-by-admin message and hides Connect/Unlink buttons
		mockMvc.perform(get("/realms/acme/account").cookie(aliceSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Account linking is managed by your administrator")))
				.andExpect(content().string(not(containsString("/identities/" + github.id() + "/link"))))
				.andExpect(content().string(not(containsString("/identities/" + link.id() + "/unlink"))));
	}

	@Test
	void adminUiRestApiRealmViewerAndExportImportRoundTripWorkCleanly() throws Exception {
		User fedUser = userService.create(acmeRealm.id(), "feduser", "fed@acme.test", "Fed", "User");
		FederatedIdentity googleLink = federatedIdentityService.linkIdentity(
				acmeRealm.id(), fedUser.id(), google.id(), "g-fed-1", "fed@gmail.com", "fedg");
		FederatedIdentity githubLink = federatedIdentityService.linkIdentity(
				acmeRealm.id(), fedUser.id(), github.id(), "gh-fed-1", "fed@github.test", "fedgh");

		Cookie superAdminCookie = login("master", "superadmin");
		Cookie viewerCookie = login("master", "acmeviewer");

		// REALM_VIEWER can view Connected Accounts tab (no Unlink button) and gets 403 on unlink
		String viewerHtml = mockMvc.perform(get("/admin/realms/acme/users/" + fedUser.id() + "?tab=connected-accounts")
						.cookie(viewerCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("g-fed-1")))
				.andExpect(content().string(not(containsString("/unlink"))))
				.andReturn().getResponse().getContentAsString();
		assertStrictCspMarkup(viewerHtml);

		mockMvc.perform(post("/admin/realms/acme/users/" + fedUser.id() + "/identities/" + googleLink.id() + "/unlink")
						.cookie(viewerCookie)
						.with(csrf()))
				.andExpect(status().isForbidden());

		// Super Admin sees Unlink button and Realm Settings controls (strict CSP)
		String adminUserHtml = mockMvc.perform(get("/admin/realms/acme/users/" + fedUser.id() + "?tab=connected-accounts")
						.cookie(superAdminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/identities/" + googleLink.id() + "/unlink")))
				.andReturn().getResponse().getContentAsString();
		assertStrictCspMarkup(adminUserHtml);

		String settingsHtml = mockMvc.perform(get("/admin/realms/acme").cookie(superAdminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Account Linking")))
				.andExpect(content().string(containsString("VERIFIED_EMAIL_AUTO")))
				.andReturn().getResponse().getContentAsString();
		assertStrictCspMarkup(settingsHtml);

		// Super Admin unlinks Google via Admin UI
		mockMvc.perform(post("/admin/realms/acme/users/" + fedUser.id() + "/identities/" + googleLink.id() + "/unlink")
						.cookie(superAdminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Google has been unlinked")));

		// Admin REST API: list & delete with cross-realm guard
		OAuth2ClientWithSecret apiClient = clientService.create(
				masterRealm.id(),
				"linking-api-client",
				new OAuth2ClientSettings(
						"Linking API Client",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(), List.of(),
						List.of(AdminApiScopes.READ, AdminApiScopes.WRITE),
						false, false, 900, 3600
				)
		);
		String token = obtainClientToken(apiClient);

		mockMvc.perform(get("/api/v1/realms/acme/users/" + fedUser.id() + "/identities")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[0].id").value(githubLink.id().toString()))
				.andExpect(jsonPath("$[0].providerAlias").value("github"))
				.andExpect(jsonPath("$[0].externalUsername").value("fedgh"));

		// Cross-realm access returns 404
		mockMvc.perform(get("/api/v1/realms/globex/users/" + fedUser.id() + "/identities")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
				.andExpect(status().isNotFound());
		mockMvc.perform(delete("/api/v1/realms/globex/users/" + fedUser.id() + "/identities/" + githubLink.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
				.andExpect(status().isNotFound());

		// Admin API can force-unlink even last auth method (incident response) and records audit log
		mockMvc.perform(delete("/api/v1/realms/acme/users/" + fedUser.id() + "/identities/" + githubLink.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
				.andExpect(status().isNoContent());
		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), fedUser.id())).isEmpty();
		assertThat(auditLogService.findPageByRealm(acmeRealm.id(), AuditAction.FEDERATED_IDENTITY_UNLINKED.name(), 0, 10).items())
				.anySatisfy(log -> assertThat(log.details()).contains("removedLastAuthMethod=true"));

		// Realm API patch + Export/Import round-trip
		mockMvc.perform(patch("/api/v1/realms/acme")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "selfService": {
								    "accountLinkingMode": "VERIFIED_EMAIL_AUTO",
								    "allowSelfServiceAccountLinking": false
								  }
								}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.selfService.accountLinkingMode").value("VERIFIED_EMAIL_AUTO"))
				.andExpect(jsonPath("$.selfService.allowSelfServiceAccountLinking").value(false));

		String exportedJson = realmExportService.export(acmeRealm.id(), RealmExportFormat.JSON);
		RealmConfigDocument doc = realmExportService.exportDocument(acmeRealm.id());
		assertThat(doc.realm().selfService().accountLinkingMode()).isEqualTo("VERIFIED_EMAIL_AUTO");
		assertThat(doc.realm().selfService().allowSelfServiceAccountLinking()).isFalse();

		// Reset and re-import via UPSERT
		realmService.updateAccountLinkingSettings(acmeRealm.id(), AccountLinkingMode.MANUAL_ONLY, true);
		realmImportService.importConfigForRealm(
				acmeRealm.name(), exportedJson.getBytes(StandardCharsets.UTF_8), RealmExportFormat.JSON, RealmImportStrategy.UPSERT);
		Realm reimported = realmService.getById(acmeRealm.id());
		assertThat(reimported.accountLinkingMode()).isEqualTo(AccountLinkingMode.VERIFIED_EMAIL_AUTO);
		assertThat(reimported.allowSelfServiceAccountLinking()).isFalse();
	}

	private org.springframework.test.web.servlet.ResultActions performBrokerLogin(
			String alias,
			String code,
			ExternalUserProfile profile
	) throws Exception {
		MvcResult init = mockMvc.perform(get("/realms/acme/broker/" + alias + "/login"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie session = init.getResponse().getCookie("SESSION");
		Map<String, String> params = parseQuery(URI.create(init.getResponse().getRedirectedUrl()));
		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class), anyString(), eq(code), anyString(), any(), any()))
				.thenReturn(profile);
		return mockMvc.perform(get("/realms/acme/broker/" + alias + "/callback")
				.cookie(session)
				.param("code", code)
				.param("state", params.get("state")));
	}

	private Cookie login(String realmSlug, String username) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private String obtainClientToken(OAuth2ClientWithSecret client) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/master/oauth2/token")
						.with(httpBasic(client.client().clientId(), client.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode node = JSON_MAPPER.readTree(result.getResponse().getContentAsString());
		return node.get("access_token").asString();
	}

	private static Cookie latestCookie(MvcResult result, Cookie fallback) {
		Cookie updated = result.getResponse().getCookie("SESSION");
		return updated != null ? updated : fallback;
	}

	private static Map<String, String> parseQuery(URI uri) {
		Map<String, String> result = new HashMap<>();
		String query = uri.getRawQuery();
		if (query == null || query.isBlank()) {
			return result;
		}
		for (String pair : query.split("&")) {
			int idx = pair.indexOf('=');
			if (idx > 0) {
				String key = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8);
				String val = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8);
				result.put(key, val);
			}
		}
		return result;
	}

	private static void assertStrictCspMarkup(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).as("No inline <script> tags").isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).as("No inline on* handlers").isFalse();
		assertThat(INLINE_STYLE_PATTERN.matcher(html).find()).as("No inline style attributes").isFalse();
	}

}
