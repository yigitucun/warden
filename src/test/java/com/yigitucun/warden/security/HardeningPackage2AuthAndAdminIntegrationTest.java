package com.yigitucun.warden.security;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.security.AdminApiScopes;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.client.application.ClientConnectionService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.application.OAuth2ClientWithSecret;
import com.yigitucun.warden.client.domain.ClientConnectionType;
import com.yigitucun.warden.client.domain.ClientLoginExperience;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminService;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.idp.domain.IdentityProviderPreset;
import com.yigitucun.warden.mfa.application.EmailMfaService;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpService;
import com.yigitucun.warden.mfa.application.TotpSetupData;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.passkey.TestSoftwareAuthenticator;
import com.yigitucun.warden.passkey.application.PasskeyRegistrationStart;
import com.yigitucun.warden.passkey.application.PasskeyService;
import com.yigitucun.warden.passkey.infrastructure.UserPasskeyHandleRepository;
import com.yigitucun.warden.passwordless.application.PasswordlessAuthService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.MfaPolicy;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.security.application.AdminAccessService;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class HardeningPackage2AuthAndAdminIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "Strong-Hardening-Password-2026!";
	private static final String DEFAULT_RP_ID = "localhost";
	private static final String DEFAULT_ORIGIN = "http://localhost:8080";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final Pattern OTP_PATTERN = Pattern.compile("\\b(\\d{6})\\b");
	private static final Pattern MAGIC_TOKEN_PATTERN = Pattern.compile("token=([A-Za-z0-9_-]+)");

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
	private GroupService groupService;

	@Autowired
	private AdminAccessService adminAccessService;

	@Autowired
	private DelegatedRealmAdminService delegatedRealmAdminService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private TotpMfaService totpMfaService;

	@Autowired
	private TotpService totpService;

	@Autowired
	private EmailMfaService emailMfaService;

	@Autowired
	private PasskeyService passkeyService;

	@Autowired
	private UserPasskeyHandleRepository handleRepository;

	@Autowired
	private PasswordlessAuthService passwordlessAuthService;

	@Autowired
	private RealmSmtpService realmSmtpService;

	@Autowired
	private OAuth2ClientService clientService;

	@Autowired
	private ClientConnectionService clientConnectionService;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private OrganizationService organizationService;

	@Autowired
	private AttackProtectionSettingsService attackProtectionSettingsService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Role masterAdminRole;
	private User superAdmin;
	private User delegatedAdmin;
	private User alice;

	@BeforeEach
	void setUp() {
		reset(emailSender);
		cleanupNonMasterRealmsAndTestData();
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.masterAdminRole = this.roleService.getOrCreate(
				this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "Master admin role");

		this.superAdmin = createVerifiedUser(this.masterRealm.id(), "pkg2-super", "pkg2-super@master.test");
		this.roleService.assignRoleToUser(this.masterRealm.id(), this.superAdmin.id(), this.masterAdminRole.id());

		this.delegatedAdmin = createVerifiedUser(this.masterRealm.id(), "pkg2-delegated", "pkg2-delegated@master.test");

		this.acmeRealm = this.realmService.create("pkg2-acme", "Pkg2 Acme");
		this.acmeRealm = this.realmService.updateSelfServiceAndEmailAuthSettings(
				this.acmeRealm.id(), true, false, true, true, true, true, true);
		this.acmeRealm = this.realmService.updateMfaSettings(
				this.acmeRealm.id(), true, true, true, false, 30, MfaPolicy.NEVER);
		this.acmeRealm = this.realmService.updateEmailMfaConfig(this.acmeRealm.id(), true, 6, 5);
		this.realmSmtpService.saveSettings(
				this.acmeRealm.id(), true, "smtp.acme.test", 587, "mailer", "smtp-secret",
				"noreply@acme.test", "Acme", true, false);

		this.alice = createVerifiedUser(this.acmeRealm.id(), "alice", "alice@acme.test");
		this.delegatedRealmAdminService.grant(
				this.acmeRealm.id(), this.delegatedAdmin.id(), DelegatedAdminAccessLevel.REALM_ADMIN, this.superAdmin.id());
	}

	@AfterEach
	void tearDown() {
		cleanupNonMasterRealmsAndTestData();
	}

	// =========================================================================
	// P1-1: Prevent Same-Factor MFA Bypass
	// =========================================================================

	@Test
	void emailOtpPrimaryCannotUseEmailAsSecondFactorButCanCompleteWithTotp() throws Exception {
		doNothing().when(emailSender).send(eq(this.acmeRealm.id()), anyString(), anyString(), anyString(), anyString());

		// Enroll both Email MFA and TOTP for Alice
		this.emailMfaService.enableForUser(this.acmeRealm, this.alice, "127.0.0.1", "JUnit");
		TotpSetupData totpSetup = this.totpMfaService.beginEnrollment(this.acmeRealm, this.alice);
		long enrollStep = this.totpService.timeStep(Instant.now());
		this.totpMfaService.confirmEnrollment(
				this.acmeRealm.id(), this.alice.id(),
				this.totpService.generateCodeAtStep(totpSetup.base32Secret(), enrollStep - 1));

		// Request Email OTP primary login
		MvcResult otpReq = this.mockMvc.perform(post("/realms/pkg2-acme/login/email")
						.with(csrf())
						.param("method", "otp")
						.param("email", "alice@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login/email/verify?sent"))
				.andReturn();
		Cookie session = extractSessionCookie(otpReq);

		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender, atLeastOnce()).send(eq(this.acmeRealm.id()), eq("alice@acme.test"), anyString(), plainCaptor.capture(), anyString());
		String loginOtp = extractOtp(plainCaptor.getValue());

		// Verify Email OTP primary -> redirected to MFA
		MvcResult otpVerify = this.mockMvc.perform(post("/realms/pkg2-acme/login/email/verify")
						.cookie(session)
						.with(csrf())
						.param("code", loginOtp))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login/mfa"))
				.andReturn();
		Cookie mfaSession = extractSessionCookieOrFallback(otpVerify, session);

		// GET /login/mfa?factor=email MUST NOT expose Email factor when primary was EMAIL_OTP
		this.mockMvc.perform(get("/realms/pkg2-acme/login/mfa").param("factor", "email").cookie(mfaSession))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/login/mfa/email/send"))));

		// POST /login/mfa/email/send MUST be rejected server-side without sending a second email
		reset(emailSender);
		this.mockMvc.perform(post("/realms/pkg2-acme/login/mfa/email/send")
						.cookie(mfaSession)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login/mfa?error"))
				.andExpect(unauthenticated());
		verify(emailSender, never()).send(eq(this.acmeRealm.id()), anyString(), anyString(), anyString(), anyString());

		// POST /login/mfa with factor=email MUST be rejected server-side
		this.mockMvc.perform(post("/realms/pkg2-acme/login/mfa")
						.cookie(mfaSession)
						.with(csrf())
						.param("factor", "email")
						.param("code", "123456"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login/mfa?error"))
				.andExpect(unauthenticated());

		// Distinct TOTP factor completes MFA cleanly
		String validTotp = this.totpService.generateCurrentCode(totpSetup.base32Secret(), Instant.now());
		this.mockMvc.perform(post("/realms/pkg2-acme/login/mfa")
						.cookie(mfaSession)
						.with(csrf())
						.param("factor", "totp")
						.param("code", validTotp))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername("alice"));
	}

	@Test
	void magicLinkPrimaryWithOnlyEmailMfaEnrolledIsRejectedRatherThanBypassingMfa() throws Exception {
		doNothing().when(emailSender).send(eq(this.acmeRealm.id()), anyString(), anyString(), anyString(), anyString());
		this.emailMfaService.enableForUser(this.acmeRealm, this.alice, "127.0.0.1", "JUnit");

		this.passwordlessAuthService.requestMagicLinkLogin(
				this.acmeRealm, "alice@acme.test", DEFAULT_ORIGIN, "127.0.0.1", "JUnit");
		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(eq(this.acmeRealm.id()), eq("alice@acme.test"), anyString(), plainCaptor.capture(), anyString());
		String rawToken = extractMagicToken(plainCaptor.getValue());

		// No distinct 2nd factor exists besides Email -> must reject cleanly with mfa_distinct_factor
		this.mockMvc.perform(post("/realms/pkg2-acme/login/magic")
						.with(csrf())
						.param("token", rawToken))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login?error=mfa_distinct_factor"))
				.andExpect(unauthenticated());
	}

	@Test
	void nonUvPasskeyPrimaryCannotCompleteMfaWithNonUvWebAuthnButCanWithUvWebAuthn() throws Exception {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		PasskeyRegistrationStart regStart = this.passkeyService.beginRegistration(this.acmeRealm, this.alice);
		String regResponse = authenticator.createRegistrationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, regStart.challengeBase64Url(), false);
		this.passkeyService.completeRegistration(
				this.acmeRealm, this.alice, regStart.pendingChallenge(), regResponse, "Security Key");

		// 1. Primary passkey login with uv=false
		MvcResult optRes = this.mockMvc.perform(post("/realms/pkg2-acme/login/passkey/options").with(csrf()))
				.andExpect(status().isOk())
				.andReturn();
		Cookie loginSession = extractSessionCookie(optRes);
		String primaryChallenge = JSON_MAPPER.readTree(optRes.getResponse().getContentAsString()).get("challenge").asString();
		byte[] storedHandle = this.handleRepository.findByRealmIdAndUserId(this.acmeRealm.id(), this.alice.id())
				.orElseThrow().userHandle();
		String nonUvAssertion = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, primaryChallenge, storedHandle, false, 1L);

		MvcResult verifyPrimary = this.mockMvc.perform(post("/realms/pkg2-acme/login/passkey/verify")
						.cookie(loginSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content(nonUvAssertion))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("MFA_REQUIRED"))
				.andExpect(jsonPath("$.redirectUrl").value("/realms/pkg2-acme/login/mfa"))
				.andExpect(unauthenticated())
				.andReturn();
		Cookie mfaSession = extractSessionCookieOrFallback(verifyPrimary, loginSession);

		// 2. WebAuthn MFA options MUST require userVerification=required after PASSKEY_NON_UV primary
		MvcResult mfaOptRes = this.mockMvc.perform(post("/realms/pkg2-acme/login/mfa/webauthn/options")
						.cookie(mfaSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.userVerification").value("required"))
				.andReturn();
		String mfaChallenge1 = JSON_MAPPER.readTree(mfaOptRes.getResponse().getContentAsString()).get("challenge").asString();

		// 3. Submitting a non-UV WebAuthn assertion (uv=false) MUST be rejected!
		String nonUvMfaAssertion = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, mfaChallenge1, null, false, 2L);
		this.mockMvc.perform(post("/realms/pkg2-acme/login/mfa/webauthn/verify")
						.cookie(mfaSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"credential\":" + nonUvMfaAssertion + "}"))
				.andExpect(status().isUnauthorized())
				.andExpect(unauthenticated());

		// 4. Requesting fresh challenge and completing with uv=true (PIN/biometric upgraded) succeeds
		MvcResult mfaOptRes2 = this.mockMvc.perform(post("/realms/pkg2-acme/login/mfa/webauthn/options")
						.cookie(mfaSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON))
				.andExpect(status().isOk())
				.andReturn();
		String mfaChallenge2 = JSON_MAPPER.readTree(mfaOptRes2.getResponse().getContentAsString()).get("challenge").asString();
		String uvMfaAssertion = authenticator.createAuthenticationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, mfaChallenge2, null, true, 3L);
		this.mockMvc.perform(post("/realms/pkg2-acme/login/mfa/webauthn/verify")
						.cookie(mfaSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"credential\":" + uvMfaAssertion + "}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("AUTHENTICATED"))
				.andExpect(authenticated().withUsername("alice"));
	}

	// =========================================================================
	// P1-2: Client & Organization SSO-Only Enforcement on Passwordless Login
	// =========================================================================

	@Test
	void passwordlessEmailLoginIsRejectedWhenOAuth2ClientOrOrganizationDisablesLocalDatabaseAuth() throws Exception {
		doNothing().when(emailSender).send(eq(this.acmeRealm.id()), anyString(), anyString(), anyString(), anyString());

		IdentityProvider idp = this.identityProviderService.create(
				this.acmeRealm.id(), IdentityProviderPreset.GITHUB, "github", "GitHub",
				true, "gh-client", "gh-secret", null, null, null, null, null, null, null, null, null, true);

		// 1. Client-level SSO-only (PASSWORD disabled, IdP enabled)
		OAuth2ClientWithSecret ssoClient = this.clientService.create(
				this.acmeRealm.id(),
				"sso-only-app",
				new OAuth2ClientSettings(
						"SSO Only App",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://app.acme.test/callback"),
						List.of(),
						List.of("openid"),
						true, false, 900, 3600
				)
		);
		this.clientConnectionService.updateConnections(
				this.acmeRealm.id(), ssoClient.client().id(), false, false, Map.of(idp.id(), true), true);

		// Trigger OAuth2 authorize to save pending client in session
		MvcResult authRedirect = this.mockMvc.perform(get("/realms/pkg2-acme/oauth2/authorize")
						.queryParam("response_type", "code")
						.queryParam("client_id", "sso-only-app")
						.queryParam("redirect_uri", "https://app.acme.test/callback")
						.queryParam("scope", "openid")
						.queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
						.queryParam("code_challenge_method", "S256")
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie ssoSession = extractSessionCookie(authRedirect);

		// Initiation GET & POST rejected
		this.mockMvc.perform(get("/realms/pkg2-acme/login/email").cookie(ssoSession))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login?error=connection_disabled"));

		this.mockMvc.perform(post("/realms/pkg2-acme/login/email")
						.cookie(ssoSession)
						.with(csrf())
						.param("method", "otp")
						.param("email", "alice@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login?error=connection_disabled"));
		verify(emailSender, never()).send(eq(this.acmeRealm.id()), anyString(), anyString(), anyString(), anyString());

		// Pre-issued magic link ALSO rejected at GET confirm and POST consume under SSO-only client!
		this.passwordlessAuthService.requestMagicLinkLogin(
				this.acmeRealm, "alice@acme.test", DEFAULT_ORIGIN, "127.0.0.1", "JUnit");
		ArgumentCaptor<String> plainCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(eq(this.acmeRealm.id()), eq("alice@acme.test"), anyString(), plainCaptor.capture(), anyString());
		String magicToken = extractMagicToken(plainCaptor.getValue());

		this.mockMvc.perform(get("/realms/pkg2-acme/login/magic")
						.param("token", magicToken)
						.cookie(ssoSession))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login?error=connection_disabled"));

		this.mockMvc.perform(post("/realms/pkg2-acme/login/magic")
						.cookie(ssoSession)
						.with(csrf())
						.param("token", magicToken))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login?error=connection_disabled"))
				.andExpect(unauthenticated());

		// 2. Organization-level SSO-only (client allows PASSWORD, but active organization only allows IdP)
		Organization ssoOrg = this.organizationService.create(this.acmeRealm.id(), "sso-org", "SSO Org");
		this.organizationService.addMember(this.acmeRealm.id(), ssoOrg.id(), this.alice.id(), List.of());
		this.organizationService.addConnection(this.acmeRealm.id(), ssoOrg.id(), ClientConnectionType.IDP, idp.id(), true);

		OAuth2ClientWithSecret orgClient = this.clientService.create(
				this.acmeRealm.id(),
				"org-sso-app",
				new OAuth2ClientSettings(
						"Org SSO App",
						List.of(OAuth2ClientService.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://org.acme.test/callback"),
						List.of(),
						List.of("openid"),
						true, false, false, 900, 3600,
						null, true, null, List.of(), null, null, null, null, null, null, null, null, null,
						ClientLoginExperience.BOTH, false, false, null, false, List.of()
				)
		);
		this.organizationService.addApplication(this.acmeRealm.id(), ssoOrg.id(), orgClient.client().id());

		MvcResult orgAuthRedirect = this.mockMvc.perform(get("/realms/pkg2-acme/oauth2/authorize")
						.queryParam("response_type", "code")
						.queryParam("client_id", "org-sso-app")
						.queryParam("redirect_uri", "https://org.acme.test/callback")
						.queryParam("scope", "openid")
						.queryParam("organization", ssoOrg.publicId())
						.queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
						.queryParam("code_challenge_method", "S256")
						.accept(MediaType.TEXT_HTML))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie orgSession = extractSessionCookie(orgAuthRedirect);

		reset(emailSender);
		this.mockMvc.perform(post("/realms/pkg2-acme/login/email")
						.cookie(orgSession)
						.with(csrf())
						.param("method", "otp")
						.param("email", "alice@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login?error=connection_disabled"));
		verify(emailSender, never()).send(eq(this.acmeRealm.id()), anyString(), anyString(), anyString(), anyString());

		this.mockMvc.perform(post("/realms/pkg2-acme/login/magic")
						.cookie(orgSession)
						.with(csrf())
						.param("token", magicToken))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/pkg2-acme/login?error=connection_disabled"))
				.andExpect(unauthenticated());
	}

	// =========================================================================
	// P1-3: Live Super Admin Verification & Session Revocation on Role Removal
	// =========================================================================

	@Test
	void revokingMasterAdminRoleDirectlyOrViaGroupImmediatelyDeniesAdminAccessAndRevokesSessions() throws Exception {
		// 1. Direct ADMIN role removal
		User directAdmin = createVerifiedUser(this.masterRealm.id(), "direct-admin", "direct@master.test");
		this.roleService.assignRoleToUser(this.masterRealm.id(), directAdmin.id(), this.masterAdminRole.id());

		Cookie directSession = formLogin(Realm.MASTER_NAME, "direct-admin", PASSWORD);
		this.mockMvc.perform(get("/admin/realms").cookie(directSession))
				.andExpect(status().isOk());

		WardenUserDetails staleDetails = new WardenUserDetails(
				this.masterRealm.id(), directAdmin.id(), directAdmin.username(), null, true, true, List.of(Role.ADMIN_ROLE_NAME));
		UsernamePasswordAuthenticationToken staleAuth = UsernamePasswordAuthenticationToken.authenticated(
				staleDetails, null, staleDetails.getAuthorities());
		assertThat(this.adminAccessService.isSuperAdmin(staleAuth)).isTrue();

		this.roleService.removeRoleFromUser(this.masterRealm.id(), directAdmin.id(), this.masterAdminRole.id());

		// Live check denies stale Authentication authorities immediately!
		assertThat(this.adminAccessService.isSuperAdmin(staleAuth)).isFalse();
		// Existing session was revoked and can no longer access /admin/**
		this.mockMvc.perform(get("/admin/realms").cookie(directSession))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());

		// 2. Group-inherited ADMIN removal via removeMember
		Group adminGroup1 = this.groupService.create(this.masterRealm.id(), "pkg2-admins-1", "Admins 1");
		this.groupService.addRole(this.masterRealm.id(), adminGroup1.id(), this.masterAdminRole.id());
		User grpUser1 = createVerifiedUser(this.masterRealm.id(), "grp-admin-1", "grp1@master.test");
		this.groupService.addMember(this.masterRealm.id(), adminGroup1.id(), grpUser1.id());

		Cookie grpSession1 = formLogin(Realm.MASTER_NAME, "grp-admin-1", PASSWORD);
		this.mockMvc.perform(get("/admin/realms").cookie(grpSession1)).andExpect(status().isOk());

		this.groupService.removeMember(this.masterRealm.id(), adminGroup1.id(), grpUser1.id());
		this.mockMvc.perform(get("/admin/realms").cookie(grpSession1))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());

		// 3. Group-inherited ADMIN removal via removeRole
		Group adminGroup2 = this.groupService.create(this.masterRealm.id(), "pkg2-admins-2", "Admins 2");
		this.groupService.addRole(this.masterRealm.id(), adminGroup2.id(), this.masterAdminRole.id());
		User grpUser2 = createVerifiedUser(this.masterRealm.id(), "grp-admin-2", "grp2@master.test");
		this.groupService.addMember(this.masterRealm.id(), adminGroup2.id(), grpUser2.id());

		Cookie grpSession2 = formLogin(Realm.MASTER_NAME, "grp-admin-2", PASSWORD);
		this.mockMvc.perform(get("/admin/realms").cookie(grpSession2)).andExpect(status().isOk());

		this.groupService.removeRole(this.masterRealm.id(), adminGroup2.id(), this.masterAdminRole.id());
		this.mockMvc.perform(get("/admin/realms").cookie(grpSession2))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());

		// 4. Group-inherited ADMIN removal via group delete
		Group adminGroup3 = this.groupService.create(this.masterRealm.id(), "pkg2-admins-3", "Admins 3");
		this.groupService.addRole(this.masterRealm.id(), adminGroup3.id(), this.masterAdminRole.id());
		User grpUser3 = createVerifiedUser(this.masterRealm.id(), "grp-admin-3", "grp3@master.test");
		this.groupService.addMember(this.masterRealm.id(), adminGroup3.id(), grpUser3.id());

		Cookie grpSession3 = formLogin(Realm.MASTER_NAME, "grp-admin-3", PASSWORD);
		this.mockMvc.perform(get("/admin/realms").cookie(grpSession3)).andExpect(status().isOk());

		this.groupService.delete(this.masterRealm.id(), adminGroup3.id());
		this.mockMvc.perform(get("/admin/realms").cookie(grpSession3))
				.andExpect(status().is3xxRedirection())
				.andExpect(unauthenticated());
	}

	// =========================================================================
	// P1-4: Delegated REALM_ADMIN Cannot Flip realm.enabled via Import
	// =========================================================================

	@Test
	void delegatedRealmAdminCannotFlipRealmEnabledViaUiOrRealmApiImportWhileSuperAdminCan() throws Exception {
		String exportedJson = this.realmExportService.export(this.acmeRealm.id(), RealmExportFormat.JSON);
		ObjectNode root = (ObjectNode) JSON_MAPPER.readTree(exportedJson);
		ObjectNode realmNode = (ObjectNode) root.get("realm");
		realmNode.put("enabled", false);
		byte[] disablePayload = JSON_MAPPER.writeValueAsBytes(root);

		Cookie delegatedSession = formLogin(Realm.MASTER_NAME, "pkg2-delegated", PASSWORD);
		Cookie superSession = formLogin(Realm.MASTER_NAME, "pkg2-super", PASSWORD);

		// Delegated REALM_ADMIN attempting to disable realm via UPSERT import -> 403 Forbidden
		MockMultipartFile disableFile = new MockMultipartFile(
				"file", "pkg2-acme-realm.json", MediaType.APPLICATION_JSON_VALUE, disablePayload);
		this.mockMvc.perform(multipart("/admin/realms/pkg2-acme/import")
						.file(disableFile)
						.param("strategy", "UPSERT")
						.cookie(delegatedSession)
						.with(csrf()))
				.andExpect(status().isForbidden())
				.andExpect(content().string(containsString("Super Admin")));
		assertThat(this.realmService.getById(this.acmeRealm.id()).enabled()).isTrue();

		// Delegated REALM_ADMIN importing unchanged enabled=true via UPSERT -> succeeds
		realmNode.put("enabled", true);
		realmNode.put("displayName", "Pkg2 Acme Updated");
		MockMultipartFile sameStatusFile = new MockMultipartFile(
				"file", "pkg2-acme-realm.json", MediaType.APPLICATION_JSON_VALUE, JSON_MAPPER.writeValueAsBytes(root));
		this.mockMvc.perform(multipart("/admin/realms/pkg2-acme/import")
						.file(sameStatusFile)
						.param("strategy", "UPSERT")
						.cookie(delegatedSession)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());
		assertThat(this.realmService.getById(this.acmeRealm.id()).displayName()).isEqualTo("Pkg2 Acme Updated");

		// Realm-scoped Admin API client cannot flip enabled -> 403 Forbidden
		OAuth2ClientWithSecret acmeApiClient = createApiClient(this.acmeRealm.id(), "pkg2-acme-api");
		String acmeToken = fetchClientCredentialsToken(this.acmeRealm.name(), "pkg2-acme-api", acmeApiClient.rawClientSecret());
		this.mockMvc.perform(post("/api/v1/realms/pkg2-acme/import")
						.param("strategy", "UPSERT")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + acmeToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content(disablePayload))
				.andExpect(status().isForbidden());
		assertThat(this.realmService.getById(this.acmeRealm.id()).enabled()).isTrue();

		// Super Admin CAN flip enabled=false via UI import
		MockMultipartFile superDisableFile = new MockMultipartFile(
				"file", "pkg2-acme-realm.json", MediaType.APPLICATION_JSON_VALUE, disablePayload);
		this.mockMvc.perform(multipart("/admin/realms/pkg2-acme/import")
						.file(superDisableFile)
						.param("strategy", "UPSERT")
						.cookie(superSession)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());
		assertThat(this.realmService.getById(this.acmeRealm.id()).enabled()).isFalse();

		// Master Admin API client CAN flip enabled=true back via REST API import
		OAuth2ClientWithSecret masterApiClient = createApiClient(this.masterRealm.id(), "pkg2-master-api");
		String masterToken = fetchClientCredentialsToken(Realm.MASTER_NAME, "pkg2-master-api", masterApiClient.rawClientSecret());
		realmNode.put("enabled", true);
		this.mockMvc.perform(post("/api/v1/realms/pkg2-acme/import")
						.param("strategy", "UPSERT")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content(JSON_MAPPER.writeValueAsBytes(root)))
				.andExpect(status().isOk());
		assertThat(this.realmService.getById(this.acmeRealm.id()).enabled()).isTrue();
	}

	// =========================================================================
	// P1-6: Custom SMTP SSRF Protection on Admin UI & REST API
	// =========================================================================

	@Test
	void customSmtpRejectsMetadataLoopbackAndPrivateHostsInAdminUiAndRestApi() throws Exception {
		Cookie superSession = formLogin(Realm.MASTER_NAME, "pkg2-super", PASSWORD);
		OAuth2ClientWithSecret masterApiClient = createApiClient(this.masterRealm.id(), "pkg2-smtp-api");
		String masterToken = fetchClientCredentialsToken(Realm.MASTER_NAME, "pkg2-smtp-api", masterApiClient.rawClientSecret());

		for (String blockedHost : List.of("127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.10", "localhost")) {
			this.mockMvc.perform(post("/admin/realms/pkg2-acme/email")
							.cookie(superSession)
							.with(csrf())
							.header("HX-Request", "true")
							.param("enabled", "true")
							.param("providerType", "SMTP")
							.param("host", blockedHost)
							.param("port", "587")
							.param("fromAddress", "noreply@acme.test"))
					.andExpect(status().isUnprocessableContent());

			this.mockMvc.perform(put("/api/v1/realms/pkg2-acme/smtp")
							.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
							.contentType(MediaType.APPLICATION_JSON)
							.content("""
									{
									  "enabled": true,
									  "providerType": "SMTP",
									  "host": "%s",
									  "port": 587,
									  "fromAddress": "noreply@acme.test"
									}
									""".formatted(blockedHost)))
					.andExpect(status().isBadRequest());
		}
	}

	// =========================================================================
	// P1-7: Fix Passkey Options User Enumeration
	// =========================================================================

	@Test
	void passkeyOptionsReturnsIdenticalEmptyAllowCredentialsWhenPreventUserEnumerationEnabled() throws Exception {
		TestSoftwareAuthenticator authenticator = new TestSoftwareAuthenticator();
		PasskeyRegistrationStart regStart = this.passkeyService.beginRegistration(this.acmeRealm, this.alice);
		String regResponse = authenticator.createRegistrationResponseJson(
				DEFAULT_RP_ID, DEFAULT_ORIGIN, regStart.challengeBase64Url(), true);
		this.passkeyService.completeRegistration(
				this.acmeRealm, this.alice, regStart.pendingChallenge(), regResponse, "Laptop Key");

		// When preventUserEnumeration=false (default), known user receives their allowCredentials
		this.attackProtectionSettingsService.updateSignupProtection(this.acmeRealm.id(), false, false, false);
		this.mockMvc.perform(post("/realms/pkg2-acme/login/passkey/options")
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"username\":\"alice\"}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.allowCredentials", hasSize(1)));

		// When preventUserEnumeration=true, existing user and non-existing user get identical empty allowCredentials
		this.attackProtectionSettingsService.updateSignupProtection(this.acmeRealm.id(), false, false, true);

		MvcResult existingUserRes = this.mockMvc.perform(post("/realms/pkg2-acme/login/passkey/options")
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"username\":\"alice\"}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.allowCredentials", hasSize(0)))
				.andReturn();

		MvcResult missingUserRes = this.mockMvc.perform(post("/realms/pkg2-acme/login/passkey/options")
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"username\":\"does-not-exist\"}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.allowCredentials", hasSize(0)))
				.andReturn();

		ObjectNode existingNode = (ObjectNode) JSON_MAPPER.readTree(existingUserRes.getResponse().getContentAsString());
		ObjectNode missingNode = (ObjectNode) JSON_MAPPER.readTree(missingUserRes.getResponse().getContentAsString());
		existingNode.remove("challenge");
		missingNode.remove("challenge");
		assertThat(existingNode).isEqualTo(missingNode);
	}

	private User createVerifiedUser(UUID realmId, String username, String email) {
		User user = this.userService.create(realmId, username, email, username, "User");
		this.userService.setEmailVerified(realmId, user.id(), true);
		this.credentialService.setPassword(realmId, user.id(), PASSWORD);
		return this.userService.getById(realmId, user.id());
	}

	private OAuth2ClientWithSecret createApiClient(UUID realmId, String clientId) {
		return this.clientService.create(
				realmId,
				clientId,
				new OAuth2ClientSettings(
						clientId,
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS),
						List.of(),
						List.of(),
						List.of(AdminApiScopes.READ, AdminApiScopes.WRITE),
						false, false, 900, 3600
				)
		);
	}

	private String fetchClientCredentialsToken(String realmSlug, String clientId, String secret) throws Exception {
		MvcResult res = this.mockMvc.perform(post("/realms/" + realmSlug + "/oauth2/token")
						.with(httpBasic(clientId, secret))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode json = JSON_MAPPER.readTree(res.getResponse().getContentAsString());
		return json.get("access_token").asString();
	}

	private Cookie formLogin(String realmSlug, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated().withUsername(username))
				.andReturn();
		return extractSessionCookie(result);
	}

	private static Cookie extractSessionCookie(MvcResult result) {
		Cookie cookie = result.getResponse().getCookie("SESSION");
		assertThat(cookie).isNotNull();
		return cookie;
	}

	private static Cookie extractSessionCookieOrFallback(MvcResult result, Cookie fallback) {
		Cookie cookie = result.getResponse().getCookie("SESSION");
		return cookie != null ? cookie : fallback;
	}

	private static String extractOtp(String plainText) {
		Matcher m = OTP_PATTERN.matcher(plainText);
		assertThat(m.find()).as("OTP code in email: %s", plainText).isTrue();
		return m.group(1);
	}

	private static String extractMagicToken(String plainText) {
		Matcher m = MAGIC_TOKEN_PATTERN.matcher(plainText);
		assertThat(m.find()).as("Magic link token in email: %s", plainText).isTrue();
		return m.group(1);
	}

	private void cleanupNonMasterRealmsAndTestData() {
		this.jdbcClient.sql("DELETE FROM delegated_realm_admins").update();
		this.jdbcClient.sql("DELETE FROM passwordless_login_challenges").update();
		this.jdbcClient.sql("DELETE FROM email_mfa_challenges").update();
		this.jdbcClient.sql("DELETE FROM user_passkeys").update();
		this.jdbcClient.sql("DELETE FROM user_passkey_handles").update();
		this.jdbcClient.sql("DELETE FROM user_totp_credentials").update();
		this.jdbcClient.sql("DELETE FROM user_recovery_codes").update();
		this.jdbcClient.sql("DELETE FROM oauth2_authorizations").update();
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM spring_session").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();

		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.jdbcClient.sql("DELETE FROM realm_smtp_settings WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM realm_attack_protection WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM organization_applications WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM organization_connections WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM organization_members WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_client_connections WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM realm_identity_providers WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM group_roles WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM user_groups WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM groups WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM user_roles WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM roles WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM credentials WHERE realm_id = :id").param("id", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM users WHERE realm_id = :id").param("id", realm.id()).update();
				this.realmService.delete(realm.id());
			}
		}

		this.realmService.findByName(Realm.MASTER_NAME).ifPresent(master -> {
			this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :id AND client_id LIKE 'pkg2-%'")
					.param("id", master.id()).update();
			this.jdbcClient.sql("DELETE FROM group_roles WHERE realm_id = :id AND group_id IN (SELECT id FROM groups WHERE realm_id = :id AND name LIKE 'pkg2-%')")
					.param("id", master.id()).update();
			this.jdbcClient.sql("DELETE FROM user_groups WHERE realm_id = :id AND group_id IN (SELECT id FROM groups WHERE realm_id = :id AND name LIKE 'pkg2-%')")
					.param("id", master.id()).update();
			this.jdbcClient.sql("DELETE FROM groups WHERE realm_id = :id AND name LIKE 'pkg2-%'")
					.param("id", master.id()).update();
			List<String> testUsers = List.of("pkg2-super", "pkg2-delegated", "direct-admin", "grp-admin-1", "grp-admin-2", "grp-admin-3");
			for (String username : testUsers) {
				this.userService.findByUsername(master.id(), username).ifPresent(u -> {
					this.jdbcClient.sql("DELETE FROM user_roles WHERE user_id = :id").param("id", u.id()).update();
					this.jdbcClient.sql("DELETE FROM credentials WHERE user_id = :id").param("id", u.id()).update();
					this.userService.delete(master.id(), u.id());
				});
			}
		});
		this.adminAccessService.clearSuperAdminCache();
	}

}
