package com.yigitucun.warden.accesscontrol;

import java.net.URI;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.accesscontrol.application.AccessRuleService;
import com.yigitucun.warden.accesscontrol.application.WaitlistService;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleMatchType;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleType;
import com.yigitucun.warden.accesscontrol.domain.RealmAccessRule;
import com.yigitucun.warden.accesscontrol.domain.WaitlistEntry;
import com.yigitucun.warden.accesscontrol.domain.WaitlistStatus;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AccessModeAndSignupProtectionIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "StrongPassword123!";
	private static final Pattern URL_PATTERN = Pattern.compile("(http://[^\\s<\"']+)");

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
	private RealmSmtpService realmSmtpService;

	@Autowired
	private AccessRuleService accessRuleService;

	@Autowired
	private WaitlistService waitlistService;

	@Autowired
	private UserInvitationService invitationService;

	@Autowired
	private AttackProtectionSettingsService attackProtectionSettingsService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User adminUser;

	@BeforeEach
	void setUp() {
		reset(emailSender);
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		adminUser = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		userService.unlock(masterRealm.id(), adminUser.id());
		credentialService.setPassword(masterRealm.id(), adminUser.id(), PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), adminUser.id(), adminRole.id());

		acmeRealm = realmService.create("acme-ac", "Acme Access");
		globexRealm = realmService.create("globex-ac", "Globex Access");
		realmSmtpService.saveSettings(
				acmeRealm.id(), true, "smtp.acme.test", 587, null, null, "noreply@acme.test", "Acme", true, false);
		realmSmtpService.saveSettings(
				globexRealm.id(), true, "smtp.globex.test", 587, null, null, "noreply@globex.test", "Globex", true, false);

		jdbcClient.sql("DELETE FROM realm_waitlist_entries").update();
		jdbcClient.sql("DELETE FROM realm_access_rules").update();
		jdbcClient.sql("DELETE FROM user_invitations").update();
		jdbcClient.sql("DELETE FROM user_action_tokens").update();
		jdbcClient.sql("DELETE FROM user_sessions").update();
		jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM realm_waitlist_entries").update();
		jdbcClient.sql("DELETE FROM realm_access_rules").update();
		jdbcClient.sql("DELETE FROM user_invitations").update();
		jdbcClient.sql("DELETE FROM user_action_tokens").update();
		jdbcClient.sql("DELETE FROM realm_smtp_settings").update();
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
	void openWithAllowlistAndBlocklistPrecedenceAndNormalization() throws Exception {
		realmService.updateAccessSettings(acmeRealm.id(), AccessMode.OPEN, true);
		accessRuleService.create(acmeRealm.id(), AccessRuleType.ALLOW, AccessRuleMatchType.DOMAIN,
				"Example.ORG.", "Partner domain", null, "admin", "127.0.0.1", "test");
		accessRuleService.create(acmeRealm.id(), AccessRuleType.BLOCK, AccessRuleMatchType.DOMAIN,
				"blocked.example.org", "Blocked subdomain", null, "admin", "127.0.0.1", "test");
		accessRuleService.create(acmeRealm.id(), AccessRuleType.BLOCK, AccessRuleMatchType.EMAIL,
				"banned@example.org", "Banned user", null, "admin", "127.0.0.1", "test");

		// Not allowlisted -> 403
		mockMvc.perform(post("/realms/acme-ac/register")
						.with(csrf())
						.param("username", "stranger")
						.param("email", "stranger@other.test")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().isForbidden())
				.andExpect(content().string(containsString("restricted to approved")));

		// Blocklist beats Allowlist (exact email, case & trailing dot) -> 403
		mockMvc.perform(post("/realms/acme-ac/register")
						.with(csrf())
						.param("username", "banned")
						.param("email", "  BANNED@EXAMPLE.ORG.  ")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().isForbidden())
				.andExpect(content().string(containsString("not permitted")));

		// Blocklist beats Allowlist (subdomain match) -> 403
		mockMvc.perform(post("/realms/acme-ac/register")
						.with(csrf())
						.param("username", "subblocked")
						.param("email", "alice@team.blocked.example.org.")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().isForbidden())
				.andExpect(content().string(containsString("not permitted")));

		// Allowlisted subdomain -> allowed!
		mockMvc.perform(post("/realms/acme-ac/register")
						.with(csrf())
						.param("username", "partner")
						.param("email", "  Partner@Dept.Example.ORG. ")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/login?registered"));

		assertThat(userService.findByEmail(acmeRealm.id(), "partner@dept.example.org")).isPresent();
	}

	@Test
	void inviteOnlyBlocksDirectSignupWhileValidInvitationWorksUnlessBlocked() throws Exception {
		realmService.updateAccessSettings(acmeRealm.id(), AccessMode.INVITE_ONLY, false);

		// Direct self-signup is disabled
		mockMvc.perform(get("/realms/acme-ac/register"))
				.andExpect(status().isNotFound());

		// Valid invitation works under INVITE_ONLY
		IssuedUserInvitation goodInvite = invitationService.createInvitation(
				acmeRealm, "invitee@acme.test", List.of(), null, null, "admin", "127.0.0.1", "test");
		mockMvc.perform(post("/realms/acme-ac/invitations/accept")
						.with(csrf())
						.param("token", goodInvite.rawToken())
						.param("username", "invitee")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().is3xxRedirection());
		assertThat(userService.findByEmail(acmeRealm.id(), "invitee@acme.test")).isPresent();

		// Blocklist still overrides a valid invitation issued before the block rule was added
		IssuedUserInvitation blockedInvite = invitationService.createInvitation(
				acmeRealm, "later@blocked.test", List.of(), null, null, "admin", "127.0.0.1", "test");
		accessRuleService.create(acmeRealm.id(), AccessRuleType.BLOCK, AccessRuleMatchType.DOMAIN,
				"blocked.test", "Revoked domain", null, "admin", "127.0.0.1", "test");

		mockMvc.perform(post("/realms/acme-ac/invitations/accept")
						.with(csrf())
						.param("token", blockedInvite.rawToken())
						.param("username", "later")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().isForbidden())
				.andExpect(content().string(containsString("Access blocked")));
		assertThat(userService.findByEmail(acmeRealm.id(), "later@blocked.test")).isEmpty();
	}

	@Test
	void waitlistSubmitDuplicateNeutralResponseApproveInviteRejectAndDelete() throws Exception {
		realmService.updateAccessSettings(acmeRealm.id(), AccessMode.WAITLIST, false);
		userService.create(acmeRealm.id(), "existing", "existing@acme.test", "Ex", "Isting");

		// Direct registration is blocked and login page links to waitlist
		mockMvc.perform(get("/realms/acme-ac/register")).andExpect(status().isNotFound());
		mockMvc.perform(get("/realms/acme-ac/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Join the waitlist")))
				.andExpect(content().string(not(containsString("Create an account"))));

		// Fresh submission
		mockMvc.perform(post("/realms/acme-ac/waitlist")
						.with(csrf())
						.param("email", "  Wait@Example.COM. ")
						.param("displayName", "Wait User")
						.param("note", "Beta access"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/waitlist?submitted"));

		// Duplicate submission returns exact same neutral redirect
		mockMvc.perform(post("/realms/acme-ac/waitlist")
						.with(csrf())
						.param("email", "wait@example.com"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/waitlist?submitted"));

		// Existing account submission also returns exact same neutral redirect without creating waitlist entry
		mockMvc.perform(post("/realms/acme-ac/waitlist")
						.with(csrf())
						.param("email", "existing@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/waitlist?submitted"));

		List<WaitlistEntry> entries = waitlistService.findPageByRealm(acmeRealm.id(), null, null, 0, 25).items();
		assertThat(entries).hasSize(1);
		WaitlistEntry entry = entries.getFirst();
		assertThat(entry.email()).isEqualTo("wait@example.com");
		assertThat(entry.status()).isEqualTo(WaitlistStatus.PENDING);

		// Admin approves -> creates real Invitation, sends email, transitions to INVITED
		Cookie adminSession = login("master", "admin", PASSWORD);
		mockMvc.perform(post("/admin/realms/acme-ac/waitlist/" + entry.id() + "/approve")
						.cookie(adminSession)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());

		WaitlistEntry invited = waitlistService.getById(acmeRealm.id(), entry.id());
		assertThat(invited.status()).isEqualTo(WaitlistStatus.INVITED);
		assertThat(invited.invitationId()).isNotNull();
		verify(emailSender).send(eq(acmeRealm.id()), eq("wait@example.com"), anyString(), anyString(), anyString());

		// Reject & delete a second entry
		Realm waitlistAcme = realmService.getById(acmeRealm.id());
		waitlistService.submit(waitlistAcme, "rejectme@example.com", "Reject", null, "127.0.0.1", "test");
		WaitlistEntry second = waitlistService.findPageByRealm(acmeRealm.id(), WaitlistStatus.PENDING, "rejectme", 0, 10)
				.items().getFirst();
		WaitlistEntry rejected = waitlistService.reject(waitlistAcme, second.id(), null, "admin", "127.0.0.1", "test");
		assertThat(rejected.status()).isEqualTo(WaitlistStatus.REJECTED);

		waitlistService.delete(waitlistAcme, second.id(), null, "admin", "127.0.0.1", "test");
		assertThat(waitlistService.findPageByRealm(acmeRealm.id(), null, "rejectme", 0, 10).items()).isEmpty();
	}

	@Test
	void disposableEmailsAndSubaddressesBlockedAtSignupWhileExistingSubaddressUserLogsIn() throws Exception {
		realmService.updateAccessSettings(acmeRealm.id(), AccessMode.OPEN, false);
		attackProtectionSettingsService.updateSignupProtection(acmeRealm.id(), true, true, false);

		// Existing user with +tag in email MUST still be able to log in normally
		User legacyPlusUser = userService.create(acmeRealm.id(), "legacyplus", "legacy+tag@acme.test", "Leg", "Acy");
		credentialService.setPassword(acmeRealm.id(), legacyPlusUser.id(), PASSWORD);
		mockMvc.perform(post("/realms/acme-ac/login")
						.with(csrf())
						.param("username", "legacyplus")
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated());

		// Disposable domain & subdomain blocked at signup
		mockMvc.perform(post("/realms/acme-ac/register")
						.with(csrf())
						.param("username", "disp1")
						.param("email", "bad@sub.mailinator.com")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Disposable or temporary email")));

		// Subaddress +tag blocked at new signup
		mockMvc.perform(post("/realms/acme-ac/register")
						.with(csrf())
						.param("username", "plusnew")
						.param("email", "alice+tag@acme.test")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("subaddresses containing '+'")));
	}

	@Test
	void preventUserEnumerationProvidesParityAcrossSignupForgotResendAndLogin() throws Exception {
		realmService.updateSelfServiceSettings(acmeRealm.id(), true, true, true);
		attackProtectionSettingsService.updateSignupProtection(acmeRealm.id(), false, false, true);

		User unverified = userService.create(acmeRealm.id(), "unver", "unver@acme.test", "Un", "Ver");
		credentialService.setPassword(acmeRealm.id(), unverified.id(), PASSWORD);

		// 1. Signup with already-registered email returns EXACT same redirect as new email (no 409)
		mockMvc.perform(post("/realms/acme-ac/register")
						.with(csrf())
						.param("username", "unver2")
						.param("email", "unver@acme.test")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/login?registered=verify"));

		// 2. Login with unverified user returns generic ?error (not ?error=email_unverified)
		mockMvc.perform(post("/realms/acme-ac/login")
						.with(csrf())
						.param("username", "unver")
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/login?error"));

		// 3. Forgot-password identical for known and unknown
		mockMvc.perform(post("/realms/acme-ac/forgot-password")
						.with(csrf())
						.param("email", "unknown@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/forgot-password?sent"));
		verify(emailSender, never()).send(any(), anyString(), anyString(), anyString(), anyString());

		mockMvc.perform(post("/realms/acme-ac/forgot-password")
						.with(csrf())
						.param("email", "unver@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/forgot-password?sent"));

		// 4. Resend-verification identical for unknown and known unverified
		clearInvocations(emailSender);
		mockMvc.perform(post("/realms/acme-ac/resend-verification")
						.with(csrf())
						.param("email", "nobody@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/resend-verification?sent"));
		verify(emailSender, never()).send(any(), anyString(), anyString(), anyString(), anyString());

		mockMvc.perform(post("/realms/acme-ac/resend-verification")
						.with(csrf())
						.param("email", "unver@acme.test"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/resend-verification?sent"));
		ArgumentCaptor<String> bodyCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(eq(acmeRealm.id()), eq("unver@acme.test"), anyString(), bodyCaptor.capture(), anyString());
		Matcher matcher = URL_PATTERN.matcher(bodyCaptor.getValue());
		assertThat(matcher.find()).isTrue();
		assertThat(UriComponentsBuilder.fromUri(URI.create(matcher.group(1))).build().getQueryParams().getFirst("token"))
				.isNotBlank();
	}

	@Test
	void preventUserEnumerationProvidesParityForCodeOnlyEmailVerificationSignup() throws Exception {
		realmService.updateSelfServiceSettings(acmeRealm.id(), true, true, true);
		realmService.updateEmailAuthSettings(acmeRealm.id(), false, true, false, false);
		attackProtectionSettingsService.updateSignupProtection(acmeRealm.id(), false, false, true);

		userService.create(acmeRealm.id(), "existingcode", "existingcode@acme.test", "Ex", "Code");

		// New email -> 302 to /verify-email/code?registered=verify + prefilled email in session
		MvcResult newSignup = mockMvc.perform(post("/realms/acme-ac/register")
						.with(csrf())
						.param("username", "newcodeuser")
						.param("email", "newcodeuser@acme.test")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/verify-email/code?registered=verify"))
				.andReturn();
		Cookie newSession = newSignup.getResponse().getCookie("SESSION");
		assertThat(newSession).isNotNull();
		mockMvc.perform(get("/realms/acme-ac/verify-email/code").cookie(newSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("value=\"newcodeuser@acme.test\"")));

		clearInvocations(emailSender);

		// Duplicate email -> IDENTICAL 302 redirect and prefilled email, and NO duplicate email sent
		MvcResult dupSignup = mockMvc.perform(post("/realms/acme-ac/register")
						.with(csrf())
						.param("username", "existingcode2")
						.param("email", "existingcode@acme.test")
						.param("password", PASSWORD)
						.param("confirmPassword", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/acme-ac/verify-email/code?registered=verify"))
				.andReturn();
		Cookie dupSession = dupSignup.getResponse().getCookie("SESSION");
		assertThat(dupSession).isNotNull();
		mockMvc.perform(get("/realms/acme-ac/verify-email/code").cookie(dupSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("value=\"existingcode@acme.test\"")));
		verify(emailSender, never()).send(any(), anyString(), anyString(), anyString(), anyString());
	}

	@Test
	void enforcesCrossRealmIsolationForWaitlistAndAccessRules() {
		acmeRealm = realmService.updateAccessSettings(acmeRealm.id(), AccessMode.WAITLIST, false);
		globexRealm = realmService.updateAccessSettings(globexRealm.id(), AccessMode.WAITLIST, false);

		waitlistService.submit(acmeRealm, "shared@example.com", "Acme Entry", null, "127.0.0.1", "test");
		WaitlistEntry acmeEntry = waitlistService.findPageByRealm(acmeRealm.id(), null, null, 0, 10).items().getFirst();

		RealmAccessRule acmeRule = accessRuleService.create(
				acmeRealm.id(), AccessRuleType.BLOCK, AccessRuleMatchType.DOMAIN,
				"isolated.test", "Acme only", null, "admin", "127.0.0.1", "test");

		// Globex cannot see, reject, or delete Acme's waitlist entry or access rule
		assertThat(waitlistService.findPageByRealm(globexRealm.id(), null, null, 0, 10).items()).isEmpty();
		assertThat(accessRuleService.listByRealm(globexRealm.id(), null, null)).isEmpty();
		assertThat(accessRuleService.isBlocked(globexRealm.id(), "user@isolated.test")).isFalse();
		assertThat(accessRuleService.isBlocked(acmeRealm.id(), "user@isolated.test")).isTrue();

		assertThatThrownBy(() -> waitlistService.getById(globexRealm.id(), acmeEntry.id()))
				.isInstanceOf(RuntimeException.class);
		assertThatThrownBy(() -> accessRuleService.delete(globexRealm.id(), acmeRule.id(), null, "admin", "127.0.0.1", "test"))
				.isInstanceOf(RuntimeException.class);
	}

	private Cookie login(String realmName, String username, String password) throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andExpect(authenticated())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
