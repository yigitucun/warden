package com.yigitucun.warden.invitation;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.web.AdminApiExceptionHandler;
import com.yigitucun.warden.api.web.UserInvitationApiController;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.invitation.application.AcceptInvitationResult;
import com.yigitucun.warden.invitation.application.InvalidInvitationTokenException;
import com.yigitucun.warden.invitation.application.InvitationAcceptanceDetails;
import com.yigitucun.warden.invitation.application.InvitationRequest;
import com.yigitucun.warden.invitation.application.InvitationResendCooldownException;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationConflictException;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.invitation.domain.InvitationStatus;
import com.yigitucun.warden.invitation.domain.UserInvitationView;
import com.yigitucun.warden.invitation.web.InvitationAcceptController;
import com.yigitucun.warden.realm.application.RealmContext;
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
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.DefaultCsrfToken;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.ui.ConcurrentModel;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class UserInvitationIntegrationTest extends AbstractIntegrationTest {

	private static final String ADMIN_PASSWORD = "Admin-Correct-Password-123!";
	private static final String INVITE_PASSWORD = "Invited-Strong-Password-123!";
	private static final Pattern TOKEN_PARAM_PATTERN = Pattern.compile("invitations/accept\\?token=([A-Za-z0-9_-]+)");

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
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private RealmSmtpService realmSmtpService;

	@Autowired
	private EmailTemplateService emailTemplateService;

	@Autowired
	private UserInvitationService invitationService;

	@Autowired
	private InvitationAcceptController invitationAcceptController;

	@Autowired
	private UserInvitationApiController userInvitationApiController;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User adminUser;
	private Role memberRole;
	private Role editorRole;
	private OAuth2Client acmeApp;
	private boolean createdMasterRealm;
	private boolean createdAdminUser;

	@BeforeEach
	void setUp() {
		reset(emailSender);
		createdMasterRealm = realmService.findByName(Realm.MASTER_NAME).isEmpty();
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		String adminUsername = "inv-admin-" + UUID.randomUUID().toString().substring(0, 8);
		adminUser = userService.findByUsername(masterRealm.id(), adminUsername)
				.orElseGet(() -> {
					createdAdminUser = true;
					return userService.create(masterRealm.id(), adminUsername, adminUsername + "@example.com", "Admin", "User");
				});
		credentialService.setPassword(masterRealm.id(), adminUser.id(), ADMIN_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), adminUser.id(), adminRole.id());

		String suffix = UUID.randomUUID().toString().substring(0, 8);
		acmeRealm = realmService.create("inv-acme-" + suffix, "Acme");
		globexRealm = realmService.create("inv-globex-" + suffix, "Globex");
		memberRole = roleService.create(acmeRealm.id(), "member", "Member role");
		editorRole = roleService.create(acmeRealm.id(), "editor", "Editor role");
		acmeApp = oauth2ClientService.create(
				acmeRealm.id(),
				"acme-portal-" + suffix,
				new OAuth2ClientSettings(
						"Acme Portal",
						List.of(OAuth2Client.AUTH_METHOD_NONE),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://portal.acme.example/callback"),
						List.of("https://portal.acme.example/"),
						List.of("openid", "profile", "email"),
						true,
						false,
						false,
						900,
						86_400,
						null,
						true,
						"Acme portal app",
						List.of(),
						"https://portal.acme.example/login",
						null,
						null,
						null,
						null
				)
		).client();
	}

	@AfterEach
	void tearDown() {
		if (acmeRealm != null) {
			cleanupRealm(acmeRealm.id());
			realmService.delete(acmeRealm.id());
		}
		if (globexRealm != null) {
			cleanupRealm(globexRealm.id());
			realmService.delete(globexRealm.id());
		}
		if (createdAdminUser && adminUser != null && masterRealm != null) {
			jdbcClient.sql("DELETE FROM user_roles WHERE realm_id = :r AND user_id = :u")
					.param("r", masterRealm.id()).param("u", adminUser.id()).update();
			jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :r AND actor_user_id = :u")
					.param("r", masterRealm.id()).param("u", adminUser.id()).update();
			credentialService.deleteAllForUser(masterRealm.id(), adminUser.id());
			userService.delete(masterRealm.id(), adminUser.id());
		}
		if (createdMasterRealm && masterRealm != null) {
			cleanupRealm(masterRealm.id());
			realmService.delete(masterRealm.id());
		}
	}

	private void cleanupRealm(UUID realmId) {
		jdbcClient.sql("DELETE FROM user_invitation_roles WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM user_invitations WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM user_sessions WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM user_roles WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM roles WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM credentials WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM users WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM realm_smtp_settings WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM realm_email_templates WHERE realm_id = :r").param("r", realmId).update();
	}

	@Test
	void createSendsEmailStoresOnlyHashAndLogsAudit() {
		enableSmtp(acmeRealm);

		IssuedUserInvitation issued = invitationService.createInvitation(
				acmeRealm,
				"  Alice@Example.COM ",
				List.of(memberRole.id()),
				acmeApp.clientId(),
				adminUser.id(),
				adminUser.username(),
				"127.0.0.1",
				"JUnit"
		);

		assertThat(issued.invitation().email()).isEqualTo("alice@example.com");
		assertThat(issued.invitation().status()).isEqualTo(InvitationStatus.PENDING);
		assertThat(issued.invitation().roleNames()).containsExactly("member");
		assertThat(issued.invitation().clientId()).isEqualTo(acmeApp.clientId());
		assertThat(issued.invitation().expiresAt())
				.isBetween(
						issued.invitation().createdAt().plusSeconds(604_790),
						issued.invitation().createdAt().plusSeconds(604_810)
				);

		String storedHash = jdbcClient.sql("SELECT token_hash FROM user_invitations WHERE id = :id")
				.param("id", issued.invitation().id())
				.query(String.class)
				.single();
		assertThat(storedHash).isEqualTo(UserInvitationService.sha256Hex(issued.rawToken()));
		assertThat(storedHash).isNotEqualTo(issued.rawToken());

		ArgumentCaptor<String> htmlCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(
				eq(acmeRealm.id()),
				eq("alice@example.com"),
				anyString(),
				anyString(),
				htmlCaptor.capture()
		);
		Matcher matcher = TOKEN_PARAM_PATTERN.matcher(htmlCaptor.getValue());
		assertThat(matcher.find()).isTrue();
		assertThat(matcher.group(1)).isEqualTo(issued.rawToken());
		assertThat(htmlCaptor.getValue()).contains("member").contains(adminUser.username());

		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.USER_INVITED)).hasSize(1);
	}

	@Test
	void batchCreateSupportsUpToFiveAndRejectsOverFiveAndDuplicates() {
		enableSmtp(acmeRealm);

		List<InvitationRequest> fiveRequests = List.of(
				new InvitationRequest("u1@example.com", List.of(memberRole.id())),
				new InvitationRequest("u2@example.com", List.of(editorRole.id())),
				new InvitationRequest("u3@example.com", List.of()),
				new InvitationRequest("u4@example.com", List.of(memberRole.id())),
				new InvitationRequest("u5@example.com", List.of(memberRole.id()))
		);
		List<IssuedUserInvitation> issued = invitationService.createInvitationsBatch(
				acmeRealm, fiveRequests, null, adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit");
		assertThat(issued).hasSize(5);

		List<InvitationRequest> sixRequests = List.of(
				new InvitationRequest("x1@example.com", List.of()),
				new InvitationRequest("x2@example.com", List.of()),
				new InvitationRequest("x3@example.com", List.of()),
				new InvitationRequest("x4@example.com", List.of()),
				new InvitationRequest("x5@example.com", List.of()),
				new InvitationRequest("x6@example.com", List.of())
		);
		assertThatThrownBy(() -> invitationService.createInvitationsBatch(
				acmeRealm, sixRequests, null, adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit"))
				.isInstanceOf(IllegalArgumentException.class);

		List<InvitationRequest> duplicateInBatch = List.of(
				new InvitationRequest("dup@example.com", List.of()),
				new InvitationRequest("DUP@example.com", List.of())
		);
		assertThatThrownBy(() -> invitationService.createInvitationsBatch(
				acmeRealm, duplicateInBatch, null, adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit"))
				.isInstanceOf(UserInvitationConflictException.class);
	}

	@Test
	void createRejectsExistingUserAndActivePendingInvitation() {
		enableSmtp(acmeRealm);
		userService.create(acmeRealm.id(), "existing", "existing@example.com", "Ex", "Isting");

		assertThatThrownBy(() -> invitationService.createInvitation(
				acmeRealm, "existing@example.com", List.of(), null, adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit"))
				.isInstanceOf(UserInvitationConflictException.class);

		invitationService.createInvitation(
				acmeRealm, "pending@example.com", List.of(), null, adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit");

		assertThatThrownBy(() -> invitationService.createInvitation(
				acmeRealm, "PENDING@example.com", List.of(), null, adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit"))
				.isInstanceOf(UserInvitationConflictException.class);
	}

	@Test
	void createFailsWithoutInsertingWhenEmailUnconfiguredOrTemplateDisabledOrDeliveryFails() {
		assertThatThrownBy(() -> invitationService.createInvitation(
				acmeRealm, "nosmtp@example.com", List.of(), null, adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit"))
				.isInstanceOf(EmailDeliveryException.class);
		assertThat(invitationService.findPageByRealm(acmeRealm.id(), 0, 25).totalItems()).isZero();

		enableSmtp(acmeRealm);
		var tpl = emailTemplateService.getOrDefault(acmeRealm.id(), EmailTemplateKey.USER_INVITATION);
		emailTemplateService.updateTemplate(
				acmeRealm.id(), EmailTemplateKey.USER_INVITATION, false,
				tpl.fromAddress(), tpl.subject(), tpl.bodyHtml(), tpl.bodyText(),
				tpl.redirectUrl(), tpl.urlLifetimeSeconds());

		assertThatThrownBy(() -> invitationService.createInvitation(
				acmeRealm, "notpl@example.com", List.of(), null, adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit"))
				.isInstanceOf(EmailDeliveryException.class);
		assertThat(invitationService.findPageByRealm(acmeRealm.id(), 0, 25).totalItems()).isZero();

		emailTemplateService.updateTemplate(
				acmeRealm.id(), EmailTemplateKey.USER_INVITATION, true,
				tpl.fromAddress(), tpl.subject(), tpl.bodyHtml(), tpl.bodyText(),
				tpl.redirectUrl(), tpl.urlLifetimeSeconds());
		doThrow(new EmailDeliveryException("SMTP down"))
				.when(emailSender).send(eq(acmeRealm.id()), eq("fail@example.com"), anyString(), anyString(), anyString());

		assertThatThrownBy(() -> invitationService.createInvitation(
				acmeRealm, "fail@example.com", List.of(memberRole.id()), null, adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit"))
				.isInstanceOf(EmailDeliveryException.class);
		assertThat(invitationService.findPageByRealm(acmeRealm.id(), 0, 25).totalItems()).isZero();
	}

	@Test
	void inspectIsReadOnlyAndAcceptConsumesAtomicallyAssignsRolesAndVerifiesEmail() {
		enableSmtp(acmeRealm);
		IssuedUserInvitation issued = invitationService.createInvitation(
				acmeRealm, "newbie@example.com", List.of(memberRole.id(), editorRole.id()),
				acmeApp.clientId(), adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit");

		// GET/inspect twice never consumes token
		InvitationAcceptanceDetails first = invitationService.inspectInvitation(acmeRealm, issued.rawToken());
		InvitationAcceptanceDetails second = invitationService.inspectInvitation(acmeRealm, issued.rawToken());
		assertThat(first.suggestedUsername()).isEqualTo("newbie");
		assertThat(first.clientName()).isEqualTo("Acme Portal");
		assertThat(second.invitation().status()).isEqualTo(InvitationStatus.PENDING);

		// Cross-realm isolation: token from acme rejected in globex
		assertThatThrownBy(() -> invitationService.inspectInvitation(globexRealm, issued.rawToken()))
				.isInstanceOf(InvalidInvitationTokenException.class);

		AcceptInvitationResult result = invitationService.acceptInvitation(
				acmeRealm, issued.rawToken(), "newbie", "New", "Bie", INVITE_PASSWORD, "127.0.0.1", "JUnit");

		assertThat(result.user().email()).isEqualTo("newbie@example.com");
		assertThat(result.user().emailVerified()).isTrue();
		assertThat(result.redirectUrl()).isEqualTo("https://portal.acme.example/login");
		assertThat(result.redirectUrl()).doesNotContain(issued.rawToken());
		assertThat(credentialService.verifyPassword(acmeRealm.id(), result.user().id(), INVITE_PASSWORD)).isTrue();
		assertThat(roleService.findRoleNamesByUser(acmeRealm.id(), result.user().id()))
				.containsExactlyInAnyOrder("member", "editor");
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.USER_INVITATION_ACCEPTED)).hasSize(1);

		// Double accept rejected
		assertThatThrownBy(() -> invitationService.acceptInvitation(
				acmeRealm, issued.rawToken(), "newbie2", "New", "Bie", INVITE_PASSWORD, "127.0.0.1", "JUnit"))
				.isInstanceOf(InvalidInvitationTokenException.class);
	}

	@Test
	void expiredInvitationIsRejectedAndFallbackRedirectNeverContainsToken() {
		enableSmtp(acmeRealm);
		IssuedUserInvitation expiredInvite = invitationService.createInvitation(
				acmeRealm, "expired@example.com", List.of(), null,
				adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit");
		jdbcClient.sql("UPDATE user_invitations SET expires_at = :past WHERE id = :id")
				.param("past", Timestamp.from(Instant.now().minusSeconds(60)))
				.param("id", expiredInvite.invitation().id())
				.update();

		assertThat(invitationService.getById(acmeRealm.id(), expiredInvite.invitation().id()).status())
				.isEqualTo(InvitationStatus.EXPIRED);
		assertThatThrownBy(() -> invitationService.acceptInvitation(
				acmeRealm, expiredInvite.rawToken(), "expireduser", "", "", INVITE_PASSWORD, "127.0.0.1", "JUnit"))
				.isInstanceOf(InvalidInvitationTokenException.class);

		IssuedUserInvitation noClientInvite = invitationService.createInvitation(
				acmeRealm, "noclient@example.com", List.of(), null,
				adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit");
		AcceptInvitationResult accepted = invitationService.acceptInvitation(
				acmeRealm, noClientInvite.rawToken(), "noclient", "", "", INVITE_PASSWORD, "127.0.0.1", "JUnit");
		assertThat(accepted.redirectUrl()).isEqualTo("/realms/" + acmeRealm.name() + "/login?invited=accepted");
		assertThat(accepted.redirectUrl()).doesNotContain(noClientInvite.rawToken());
	}

	@Test
	void resendEnforcesCooldownRotatesTokenAndLogsAuditAndRevokeBlocksAcceptance() {
		enableSmtp(acmeRealm);
		IssuedUserInvitation issued = invitationService.createInvitation(
				acmeRealm, "rotate@example.com", List.of(memberRole.id()), null,
				adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit");

		// Cooldown blocks immediate resend
		assertThatThrownBy(() -> invitationService.resendInvitation(
				acmeRealm, issued.invitation().id(), adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit"))
				.isInstanceOf(InvitationResendCooldownException.class);

		// Move last_sent_at back > 60s
		jdbcClient.sql("UPDATE user_invitations SET last_sent_at = :past WHERE id = :id")
				.param("past", Timestamp.from(Instant.now().minusSeconds(65)))
				.param("id", issued.invitation().id())
				.update();

		IssuedUserInvitation resent = invitationService.resendInvitation(
				acmeRealm, issued.invitation().id(), adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit");
		assertThat(resent.rawToken()).isNotEqualTo(issued.rawToken());
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.USER_INVITATION_RESENT)).hasSize(1);

		// Old token invalidated immediately
		assertThatThrownBy(() -> invitationService.inspectInvitation(acmeRealm, issued.rawToken()))
				.isInstanceOf(InvalidInvitationTokenException.class);
		// New token works
		assertThat(invitationService.inspectInvitation(acmeRealm, resent.rawToken()).invitation().status())
				.isEqualTo(InvitationStatus.PENDING);

		// Revoke invalidates token and blocks resend/re-revoke
		UserInvitationView revoked = invitationService.revokeInvitation(
				acmeRealm, issued.invitation().id(), adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit");
		assertThat(revoked.status()).isEqualTo(InvitationStatus.REVOKED);
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.USER_INVITATION_REVOKED)).hasSize(1);

		assertThatThrownBy(() -> invitationService.inspectInvitation(acmeRealm, resent.rawToken()))
				.isInstanceOf(InvalidInvitationTokenException.class);
		assertThatThrownBy(() -> invitationService.resendInvitation(
				acmeRealm, issued.invitation().id(), adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit"))
				.isInstanceOf(UserInvitationConflictException.class);
		assertThatThrownBy(() -> invitationService.revokeInvitation(
				acmeRealm, issued.invitation().id(), adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit"))
				.isInstanceOf(UserInvitationConflictException.class);
	}

	@Test
	void acceptControllerSetsNoReferrerAndNoStoreHeadersAndNeverEchoesInvalidToken() {
		enableSmtp(acmeRealm);
		IssuedUserInvitation issued = invitationService.createInvitation(
				acmeRealm, "ctrl@example.com", List.of(), null,
				adminUser.id(), adminUser.username(), "127.0.0.1", "JUnit");

		RealmContext.callWith(acmeRealm, () -> {
			MockHttpServletRequest getReq = new MockHttpServletRequest();
			MockHttpServletResponse getResp = new MockHttpServletResponse();
			ConcurrentModel getModel = new ConcurrentModel();
			String view = invitationAcceptController.acceptForm(
					issued.rawToken(),
					new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "test-csrf"),
					getReq,
					getResp,
					getModel
			);
			assertThat(view).isEqualTo("pages/invitation_accept");
			assertThat(getResp.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
			assertThat(getResp.getHeader("Cache-Control")).isEqualTo("no-store");
			assertThat(getModel.get("valid")).isEqualTo(true);
			assertThat(getModel.get("email")).isEqualTo("ctrl@example.com");

			// Invalid token never echoed
			String badToken = "bad-secret-token-should-not-echo";
			MockHttpServletResponse badResp = new MockHttpServletResponse();
			ConcurrentModel badModel = new ConcurrentModel();
			invitationAcceptController.acceptForm(
					badToken,
					new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "test-csrf"),
					new MockHttpServletRequest(),
					badResp,
					badModel
			);
			assertThat(badResp.getStatus()).isEqualTo(400);
			assertThat(badResp.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
			assertThat(badResp.getHeader("Cache-Control")).isEqualTo("no-store");
			assertThat(badModel.toString()).doesNotContain(badToken);

			// POST consumes token and redirects cleanly
			MockHttpServletResponse postResp = new MockHttpServletResponse();
			String redirect = invitationAcceptController.accept(
					issued.rawToken(),
					"ctrluser",
					"Ctrl",
					"User",
					INVITE_PASSWORD,
					INVITE_PASSWORD,
					new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "test-csrf"),
					new MockHttpServletRequest(),
					postResp,
					new RedirectAttributesModelMap(),
					new ConcurrentModel()
			);
			assertThat(postResp.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
			assertThat(postResp.getHeader("Cache-Control")).isEqualTo("no-store");
			assertThat(redirect).isEqualTo("redirect:/realms/" + acmeRealm.name() + "/login?invited=accepted");
			assertThat(redirect).doesNotContain(issued.rawToken());
			return null;
		});
	}

	@Test
	void adminUiRendersWarningListCreateFormAndManagesInvitations() throws Exception {
		Cookie sessionCookie = loginAsMasterAdmin();

		// SMTP disabled -> warning alert linking to /admin/realms/{realm}/email
		mockMvc.perform(get("/admin/realms/{realm}/invitations", acmeRealm.name()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(org.hamcrest.Matchers.containsString("/admin/realms/" + acmeRealm.name() + "/email")));

		// Create page renders CSP-safe batch row hooks
		MvcResult newPage = mockMvc.perform(get("/admin/realms/{realm}/invitations/new", acmeRealm.name()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andReturn();
		String newHtml = newPage.getResponse().getContentAsString(StandardCharsets.UTF_8);
		assertThat(newHtml)
				.contains("data-invite-rows")
				.contains("data-invite-row")
				.contains("data-invite-add-row")
				.contains("data-invite-remove-row")
				.contains("data-max-rows=\"5\"")
				.doesNotContain("onclick=")
				.doesNotContain("onchange=");

		enableSmtp(acmeRealm);
		mockMvc.perform(post("/admin/realms/{realm}/invitations", acmeRealm.name())
						.cookie(sessionCookie)
						.with(csrf())
						.param("clientId", acmeApp.clientId())
						.param("emails", "ui1@example.com")
						.param("roleIds", memberRole.id().toString())
						.param("emails", "ui2@example.com")
						.param("roleIds", ""))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/" + acmeRealm.name() + "/invitations"));

		assertThat(invitationService.findPageByRealm(acmeRealm.id(), 0, 25).totalItems()).isEqualTo(2);

		mockMvc.perform(get("/admin/realms/{realm}/invitations", acmeRealm.name()).cookie(sessionCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(org.hamcrest.Matchers.containsString("ui1@example.com")))
				.andExpect(content().string(org.hamcrest.Matchers.containsString("ui2@example.com")))
				.andExpect(content().string(org.hamcrest.Matchers.containsString("hx-confirm=")));
	}

	@Test
	void restApiListsCreatesResendsRevokesWithoutExposingTokens() throws Exception {
		enableSmtp(acmeRealm);
		MockMvc apiMvc = MockMvcBuilders.standaloneSetup(userInvitationApiController)
				.setControllerAdvice(new AdminApiExceptionHandler())
				.build();
		Authentication auth = new UsernamePasswordAuthenticationToken("client:master:admin-cli", "n/a", List.of());

		MvcResult created = apiMvc.perform(post("/api/v1/realms/{realm}/invitations", acmeRealm.name())
						.principal(auth)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"email\":\"api@example.com\",\"roleIds\":[\"" + memberRole.id() + "\"]}"))
				.andExpect(status().isCreated())
				.andExpect(header().exists("Location"))
				.andExpect(jsonPath("$.email").value("api@example.com"))
				.andExpect(jsonPath("$.status").value("PENDING"))
				.andExpect(jsonPath("$.tokenHash").doesNotExist())
				.andExpect(jsonPath("$.rawToken").doesNotExist())
				.andReturn();

		String location = created.getResponse().getHeader("Location");
		assertThat(location).isNotNull();
		String idStr = location.substring(location.lastIndexOf('/') + 1);

		apiMvc.perform(get("/api/v1/realms/{realm}/invitations", acmeRealm.name()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalItems").value(1))
				.andExpect(jsonPath("$.items[0].email").value("api@example.com"));

		apiMvc.perform(get("/api/v1/realms/{realm}/invitations/{id}", acmeRealm.name(), idStr))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(idStr))
				.andExpect(jsonPath("$.tokenHash").doesNotExist());

		jdbcClient.sql("UPDATE user_invitations SET last_sent_at = :past WHERE id = :id")
				.param("past", Timestamp.from(Instant.now().minusSeconds(65)))
				.param("id", UUID.fromString(idStr))
				.update();

		apiMvc.perform(post("/api/v1/realms/{realm}/invitations/{id}/resend", acmeRealm.name(), idStr)
						.principal(auth))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("PENDING"))
				.andExpect(jsonPath("$.tokenHash").doesNotExist())
				.andExpect(jsonPath("$.rawToken").doesNotExist());

		apiMvc.perform(delete("/api/v1/realms/{realm}/invitations/{id}", acmeRealm.name(), idStr)
						.principal(auth))
				.andExpect(status().isNoContent());

		// Exactly one audit entry per REST mutation (no duplicates from service + helper)
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.USER_INVITED)).hasSize(1);
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.USER_INVITATION_RESENT)).hasSize(1);
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.USER_INVITATION_REVOKED)).hasSize(1);
	}

	private void enableSmtp(Realm realm) {
		realmSmtpService.saveSettings(
				realm.id(),
				true,
				"smtp.example.test",
				587,
				"mailer",
				"secret",
				"no-reply@example.test",
				"Warden",
				true,
				false
		);
	}

	private List<AuditLog> auditActionsFor(UUID realmId, AuditAction action) {
		return auditLogService.findPageByRealm(realmId, action.name(), 0, 50).items();
	}

	private Cookie loginAsMasterAdmin() throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", adminUser.username())
						.param("password", ADMIN_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		if (sessionCookie != null) {
			return sessionCookie;
		}
		var session = loginResult.getRequest().getSession(false);
		assertThat(session).isNotNull();
		return new Cookie("SESSION", session.getId());
	}

}
