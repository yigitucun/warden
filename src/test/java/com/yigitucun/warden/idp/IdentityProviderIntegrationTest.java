package com.yigitucun.warden.idp;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.idp.application.ExternalOAuthClient;
import com.yigitucun.warden.idp.application.ExternalUserProfile;
import com.yigitucun.warden.idp.application.FederatedIdentityService;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.FederatedIdentity;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderType;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpService;
import com.yigitucun.warden.mfa.application.TotpSetupData;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class IdentityProviderIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final String LOCAL_USER_PASSWORD = "Local-User-Password-123!";
	private static final String GOOGLE_SECRET_V1 = "google-oauth-client-secret-v1-xyz";
	private static final String GITHUB_SECRET_V1 = "github-oauth-client-secret-v1-abc";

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
	private IdentityProviderService identityProviderService;

	@Autowired
	private FederatedIdentityService federatedIdentityService;

	@Autowired
	private TotpMfaService totpMfaService;

	@Autowired
	private TotpService totpService;

	@Autowired
	private UserSessionService userSessionService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private ExternalOAuthClient externalOAuthClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;

	@BeforeEach
	void setUp() {
		reset(externalOAuthClient);
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		userService.unlock(masterRealm.id(), admin.id());
		credentialService.setPassword(masterRealm.id(), admin.id(), ADMIN_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM user_federated_identities").update();
		jdbcClient.sql("DELETE FROM realm_identity_providers").update();
		jdbcClient.sql("DELETE FROM user_recovery_codes").update();
		jdbcClient.sql("DELETE FROM user_totp_credentials").update();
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
	void managesProvidersInAdminUiEncryptsAndPreservesSecretsAndShowsOnlyEnabledButtonsOnLogin() throws Exception {
		Cookie adminCookie = loginAsMasterAdmin();

		// 1. Empty state rendered initially
		mockMvc.perform(get("/admin/realms/acme/identity-providers").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("No identity providers configured")));

		// Login page shows no social login buttons when none are configured
		mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("Continue with Google"))))
				.andExpect(content().string(not(containsString("Continue with GitHub"))));

		// 2. Create Google provider via Admin Console (htmx)
		mockMvc.perform(post("/admin/realms/acme/identity-providers")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("providerType", "GOOGLE")
						.param("displayName", "Google")
						.param("enabled", "true")
						.param("clientId", "acme-google-client-id")
						.param("clientSecret", GOOGLE_SECRET_V1)
						.param("scopes", "openid email profile")
						.param("autoCreateUsers", "true"))
				.andExpect(status().isOk())
				.andExpect(header().exists("HX-Redirect"));

		IdentityProvider google = identityProviderService.getByAlias(acmeRealm.id(), "google");

		// Client secret is encrypted in DB (AES-256-GCM), never stored in plaintext
		String rawStoredSecret = jdbcClient.sql(
						"SELECT encrypted_client_secret FROM realm_identity_providers WHERE id = :id")
				.param("id", google.id())
				.query(String.class)
				.single();
		assertThat(rawStoredSecret)
				.isNotBlank()
				.isNotEqualTo(GOOGLE_SECRET_V1)
				.doesNotContain(GOOGLE_SECRET_V1);
		assertThat(identityProviderService.decryptClientSecret(google)).isEqualTo(GOOGLE_SECRET_V1);

		// Detail page shows copyable read-only Callback URL and never leaks client_secret in HTML
		mockMvc.perform(get("/admin/realms/acme/identity-providers/" + google.id()).cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/realms/acme/broker/google/callback")))
				.andExpect(content().string(not(containsString(GOOGLE_SECRET_V1))))
				.andExpect(content().string(not(containsString(rawStoredSecret))));

		// Duplicate provider type in same realm returns 409 Conflict
		mockMvc.perform(post("/admin/realms/acme/identity-providers")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("providerType", "GOOGLE")
						.param("displayName", "Google Duplicate")
						.param("enabled", "true")
						.param("clientId", "dup-client")
						.param("clientSecret", "dup-secret"))
				.andExpect(status().isConflict());

		// 3. Updating with blank clientSecret preserves existing encrypted secret
		String updateHtml = mockMvc.perform(post("/admin/realms/acme/identity-providers/" + google.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("displayName", "Acme Google SSO")
						.param("clientId", "acme-google-client-v2")
						.param("clientSecret", "")
						.param("scopes", "openid email profile")
						.param("autoCreateUsers", "true"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Identity provider settings updated.")))
				.andReturn()
				.getResponse()
				.getContentAsString();
		assertThat(updateHtml).doesNotContain(GOOGLE_SECRET_V1);

		IdentityProvider updatedGoogle = identityProviderService.getById(acmeRealm.id(), google.id());
		assertThat(updatedGoogle.displayName()).isEqualTo("Acme Google SSO");
		assertThat(updatedGoogle.clientId()).isEqualTo("acme-google-client-v2");
		assertThat(identityProviderService.decryptClientSecret(updatedGoogle)).isEqualTo(GOOGLE_SECRET_V1);

		// Create GitHub provider initially disabled
		IdentityProvider github = identityProviderService.create(
				acmeRealm.id(),
				IdentityProviderType.GITHUB,
				"GitHub",
				false,
				"acme-github-client",
				GITHUB_SECRET_V1,
				"",
				true
		);
		assertThat(github.scopes()).isEqualTo("read:user user:email");

		// 4. Acme login page shows ONLY enabled Google button (not disabled GitHub), and Globex login shows neither
		mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Continue with Acme Google SSO")))
				.andExpect(content().string(containsString("/realms/acme/broker/google/login")))
				.andExpect(content().string(not(containsString("Continue with GitHub"))));

		mockMvc.perform(get("/realms/globex/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("Continue with Acme Google SSO"))));

		// Disable Google via status endpoint -> disappears from login page
		mockMvc.perform(post("/admin/realms/acme/identity-providers/" + google.id() + "/status")
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "false")
						.param("view", "detail"))
				.andExpect(status().isOk());

		mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("Continue with Acme Google SSO"))));

		// Cross-realm admin isolation: cannot access or delete Acme provider via Globex URL
		mockMvc.perform(get("/admin/realms/globex/identity-providers/" + google.id()).cookie(adminCookie))
				.andExpect(status().isNotFound());
		mockMvc.perform(delete("/admin/realms/globex/identity-providers/" + google.id())
						.cookie(adminCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		// 5. Delete provider and verify IDP_CONFIGURED / IDP_DELETED audit logs contain zero secrets
		mockMvc.perform(delete("/admin/realms/acme/identity-providers/" + google.id())
						.cookie(adminCookie)
						.with(csrf())
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Redirect", "/admin/realms/acme/identity-providers"));

		assertThat(identityProviderService.findById(acmeRealm.id(), google.id())).isEmpty();

		List<AuditLog> configuredLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.IDP_CONFIGURED.name(), 0, 20)
				.items();
		assertThat(configuredLogs).hasSize(3);
		assertThat(configuredLogs)
				.extracting(log -> String.valueOf(log.details()))
				.allMatch(details -> !details.contains(GOOGLE_SECRET_V1) && !details.contains(GITHUB_SECRET_V1));

		List<AuditLog> deletedLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.IDP_DELETED.name(), 0, 10)
				.items();
		assertThat(deletedLogs).hasSize(1);
		assertThat(deletedLogs.getFirst().details()).isEqualTo("provider=google");
	}

	@Test
	void rejectsStateMismatchAndProvisionsOrSignsInFederatedUsersWithSessionsAndAuditLogs() throws Exception {
		IdentityProvider google = identityProviderService.create(
				acmeRealm.id(),
				IdentityProviderType.GOOGLE,
				"Google",
				true,
				"acme-google-id",
				GOOGLE_SECRET_V1,
				"openid email profile",
				true
		);
		IdentityProvider github = identityProviderService.create(
				acmeRealm.id(),
				IdentityProviderType.GITHUB,
				"GitHub",
				true,
				"acme-github-id",
				GITHUB_SECRET_V1,
				"read:user user:email",
				true
		);

		// 1. State mismatch is rejected before calling external token endpoint
		MvcResult initBadState = mockMvc.perform(get("/realms/acme/broker/google/login"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie badStateSession = initBadState.getResponse().getCookie("SESSION");
		assertThat(badStateSession).isNotNull();
		URI redirectToGoogle = URI.create(initBadState.getResponse().getRedirectedUrl());
		assertThat(redirectToGoogle.getHost()).isEqualTo("accounts.google.com");
		Map<String, String> googleQuery = parseQuery(redirectToGoogle);
		assertThat(googleQuery.get("client_id")).isEqualTo("acme-google-id");
		assertThat(googleQuery.get("redirect_uri")).isEqualTo("http://localhost/realms/acme/broker/google/callback");
		assertThat(googleQuery.get("state")).isNotBlank();
		assertThat(googleQuery.get("nonce")).isNotBlank();

		mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(badStateSession)
						.param("code", "auth-code-1")
						.param("state", "tampered-wrong-state"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());

		verifyNoInteractions(externalOAuthClient);
		List<AuditLog> failureLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.FEDERATED_LOGIN_FAILURE.name(), 0, 10)
				.items();
		assertThat(failureLogs).hasSize(1);
		assertThat(failureLogs.getFirst().details()).contains("reason=invalid_state");

		// Replaying callback on the same session even with original state is also rejected (state consumed once!)
		mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(badStateSession)
						.param("code", "auth-code-1")
						.param("state", googleQuery.get("state")))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());

		// 2. First-time Google login auto-provisions User + FederatedIdentity + UserSession + FEDERATED_LOGIN_SUCCESS
		MvcResult initGoogle = mockMvc.perform(get("/realms/acme/broker/google/login"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie googleFlowSession = initGoogle.getResponse().getCookie("SESSION");
		Map<String, String> validGoogleQuery = parseQuery(URI.create(initGoogle.getResponse().getRedirectedUrl()));

		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class),
				eq(GOOGLE_SECRET_V1),
				eq("google-code-123"),
				eq("http://localhost/realms/acme/broker/google/callback"),
				eq(validGoogleQuery.get("nonce"))
		)).thenReturn(new ExternalUserProfile(
				"google-sub-999",
				"Clara.Oswald@acme.test",
				true,
				"Clara",
				"Oswald",
				null
		));

		MvcResult googleCallback = mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(googleFlowSession)
						.param("code", "google-code-123")
						.param("state", validGoogleQuery.get("state")))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/"))
				.andExpect(authenticated())
				.andReturn();

		Cookie loggedInCookie = googleCallback.getResponse().getCookie("SESSION");
		assertThat(loggedInCookie).isNotNull();
		assertThat(loggedInCookie.getValue()).isNotEqualTo(googleFlowSession.getValue());

		User provisionedUser = userService.findByEmail(acmeRealm.id(), "clara.oswald@acme.test").orElseThrow();
		assertThat(provisionedUser.username()).isEqualTo("clara.oswald");
		assertThat(provisionedUser.firstName()).isEqualTo("Clara");
		assertThat(provisionedUser.lastName()).isEqualTo("Oswald");
		assertThat(provisionedUser.emailVerified()).isTrue();

		List<FederatedIdentity> links = federatedIdentityService.findAllByUser(acmeRealm.id(), provisionedUser.id());
		assertThat(links).hasSize(1);
		assertThat(links.getFirst().providerId()).isEqualTo(google.id());
		assertThat(links.getFirst().externalUserId()).isEqualTo("google-sub-999");

		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), provisionedUser.id())).hasSize(1);
		mockMvc.perform(get("/realms/acme/account").cookie(loggedInCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("clara.oswald@acme.test")));

		List<AuditLog> successLogs = auditLogService
				.findPageByRealm(acmeRealm.id(), AuditAction.FEDERATED_LOGIN_SUCCESS.name(), 0, 10)
				.items();
		assertThat(successLogs).hasSize(1);
		assertThat(successLogs.getFirst().actorUserId()).isEqualTo(provisionedUser.id());
		assertThat(successLogs.getFirst().details())
				.isEqualTo("provider=google")
				.doesNotContain(GOOGLE_SECRET_V1)
				.doesNotContain("google-code-123");

		// 3. Second login with same external_user_id signs in existing linked user without creating a duplicate
		mockMvc.perform(post("/realms/acme/logout").cookie(loggedInCookie).with(csrf()))
				.andExpect(status().is3xxRedirection());

		MvcResult initGoogle2 = mockMvc.perform(get("/realms/acme/broker/google/login"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie googleFlowSession2 = initGoogle2.getResponse().getCookie("SESSION");
		Map<String, String> validGoogleQuery2 = parseQuery(URI.create(initGoogle2.getResponse().getRedirectedUrl()));

		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class),
				eq(GOOGLE_SECRET_V1),
				eq("google-code-456"),
				eq("http://localhost/realms/acme/broker/google/callback"),
				eq(validGoogleQuery2.get("nonce"))
		)).thenReturn(new ExternalUserProfile(
				"google-sub-999",
				"clara.oswald@acme.test",
				true,
				"Clara",
				"Oswald",
				null
		));

		mockMvc.perform(get("/realms/acme/broker/google/callback")
						.cookie(googleFlowSession2)
						.param("code", "google-code-456")
						.param("state", validGoogleQuery2.get("state")))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/"))
				.andExpect(authenticated());

		assertThat(userService.findAllByRealm(acmeRealm.id())).hasSize(1);

		// 4. Email conflict with an unlinked existing local user is rejected (prevents silent account takeover)
		User localUser = userService.create(acmeRealm.id(), "existinglocal", "conflict@acme.test", "Local", "User");
		credentialService.setPassword(acmeRealm.id(), localUser.id(), LOCAL_USER_PASSWORD);

		MvcResult initGitHub = mockMvc.perform(get("/realms/acme/broker/github/login"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie githubSession = initGitHub.getResponse().getCookie("SESSION");
		URI redirectToGitHub = URI.create(initGitHub.getResponse().getRedirectedUrl());
		assertThat(redirectToGitHub.getHost()).isEqualTo("github.com");
		Map<String, String> githubQuery = parseQuery(redirectToGitHub);
		assertThat(githubQuery).doesNotContainKey("nonce");

		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class),
				eq(GITHUB_SECRET_V1),
				eq("gh-code-conflict"),
				eq("http://localhost/realms/acme/broker/github/callback"),
				eq(null)
		)).thenReturn(new ExternalUserProfile(
				"gh-user-42",
				"conflict@acme.test",
				true,
				"Attacker",
				"GitHub",
				"octocat"
		));

		mockMvc.perform(get("/realms/acme/broker/github/callback")
						.cookie(githubSession)
						.param("code", "gh-code-conflict")
						.param("state", githubQuery.get("state")))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login?error"))
				.andExpect(unauthenticated());

		assertThat(federatedIdentityService.findAllByUser(acmeRealm.id(), localUser.id())).isEmpty();
		assertThat(federatedIdentityService.findByExternalIdentity(acmeRealm.id(), github.id(), "gh-user-42")).isEmpty();
	}

	@Test
	void enforcesTotpMfaChallengeOnFederatedLoginWhenUserHasMfaEnabled() throws Exception {
		identityProviderService.create(
				acmeRealm.id(),
				IdentityProviderType.GITHUB,
				"GitHub",
				true,
				"acme-github-id",
				GITHUB_SECRET_V1,
				"read:user user:email",
				true
		);

		// First login creates federated user
		MvcResult init1 = mockMvc.perform(get("/realms/acme/broker/github/login"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie flowCookie1 = init1.getResponse().getCookie("SESSION");
		Map<String, String> q1 = parseQuery(URI.create(init1.getResponse().getRedirectedUrl()));

		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class),
				eq(GITHUB_SECRET_V1),
				eq("gh-code-1"),
				eq("http://localhost/realms/acme/broker/github/callback"),
				eq(null)
		)).thenReturn(new ExternalUserProfile(
				"gh-777",
				"dev@acme.test",
				true,
				"Dev",
				"User",
				"octodev"
		));

		Cookie firstLoginCookie = mockMvc.perform(get("/realms/acme/broker/github/callback")
						.cookie(flowCookie1)
						.param("code", "gh-code-1")
						.param("state", q1.get("state")))
				.andExpect(authenticated())
				.andReturn()
				.getResponse()
				.getCookie("SESSION");

		mockMvc.perform(post("/realms/acme/logout").cookie(firstLoginCookie).with(csrf()))
				.andExpect(status().is3xxRedirection());

		// Enroll TOTP MFA on the federated user
		User octodev = userService.findByUsername(acmeRealm.id(), "octodev").orElseThrow();
		TotpSetupData setup = totpMfaService.beginEnrollment(acmeRealm, octodev);
		String enrollCode = totpService.generateCurrentCode(setup.base32Secret(), Instant.now());
		totpMfaService.confirmEnrollment(acmeRealm.id(), octodev.id(), enrollCode);
		jdbcClient.sql("UPDATE user_totp_credentials SET last_used_time_step = last_used_time_step - 1 WHERE user_id = :id")
				.param("id", octodev.id())
				.update();
		jdbcClient.sql("DELETE FROM user_sessions").update();

		// Next federated login transitions to PENDING_MFA (/realms/acme/login/mfa) without active user_session yet
		MvcResult init2 = mockMvc.perform(get("/realms/acme/broker/github/login"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie flowCookie2 = init2.getResponse().getCookie("SESSION");
		Map<String, String> q2 = parseQuery(URI.create(init2.getResponse().getRedirectedUrl()));

		when(externalOAuthClient.exchangeCodeForProfile(
				any(IdentityProvider.class),
				eq(GITHUB_SECRET_V1),
				eq("gh-code-2"),
				eq("http://localhost/realms/acme/broker/github/callback"),
				eq(null)
		)).thenReturn(new ExternalUserProfile(
				"gh-777",
				"dev@acme.test",
				true,
				"Dev",
				"User",
				"octodev"
		));

		MvcResult pendingResult = mockMvc.perform(get("/realms/acme/broker/github/callback")
						.cookie(flowCookie2)
						.param("code", "gh-code-2")
						.param("state", q2.get("state")))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme/login/mfa"))
				.andExpect(unauthenticated())
				.andReturn();

		Cookie pendingMfaCookie = pendingResult.getResponse().getCookie("SESSION");
		assertThat(pendingMfaCookie).isNotNull();
		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), octodev.id())).isEmpty();

		// Completing TOTP challenge establishes full authenticated session + user_sessions row
		String otp = totpService.generateCurrentCode(setup.base32Secret(), Instant.now());
		mockMvc.perform(post("/realms/acme/login/mfa")
						.cookie(pendingMfaCookie)
						.with(csrf())
						.param("code", otp))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/"))
				.andExpect(authenticated());

		assertThat(userSessionService.findActiveByUser(acmeRealm.id(), octodev.id())).hasSize(1);
	}

	private Cookie loginAsMasterAdmin() throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", ADMIN_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie cookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(cookie).isNotNull();
		return cookie;
	}

	private static Map<String, String> parseQuery(URI uri) {
		Map<String, String> params = new HashMap<>();
		String rawQuery = uri.getRawQuery();
		if (rawQuery == null || rawQuery.isEmpty()) {
			return params;
		}
		for (String pair : rawQuery.split("&")) {
			int idx = pair.indexOf('=');
			if (idx > 0) {
				params.put(
						URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8),
						URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8)
				);
			}
		}
		return params;
	}

}
