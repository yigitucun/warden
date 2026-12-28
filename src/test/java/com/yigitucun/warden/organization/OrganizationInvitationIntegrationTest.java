package com.yigitucun.warden.organization;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.api.web.AdminApiExceptionHandler;
import com.yigitucun.warden.api.web.OrganizationInvitationApiController;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.application.OAuth2ClientSettings;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.email.application.EmailSender;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.invitation.application.AcceptInvitationResult;
import com.yigitucun.warden.invitation.application.InvalidInvitationTokenException;
import com.yigitucun.warden.invitation.application.InvitationAcceptanceDetails;
import com.yigitucun.warden.invitation.application.InvitationRequest;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationConflictException;
import com.yigitucun.warden.invitation.application.UserInvitationNotFoundException;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.invitation.domain.InvitationStatus;
import com.yigitucun.warden.invitation.web.InvitationAcceptController;
import com.yigitucun.warden.organization.application.OrganizationAccessDeniedException;
import com.yigitucun.warden.organization.application.OrganizationLookup;
import com.yigitucun.warden.organization.application.OrganizationRoleNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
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
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class OrganizationInvitationIntegrationTest extends AbstractIntegrationTest {

	private static final String EXISTING_PASSWORD = "Existing-Strong-Password-123!";
	private static final String NEW_USER_PASSWORD = "New-Org-User-Password-123!";

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private RealmSmtpService realmSmtpService;

	@Autowired
	private UserInvitationService invitationService;

	@Autowired
	private InvitationAcceptController invitationAcceptController;

	@Autowired
	private OrganizationInvitationApiController orgInvitationApiController;

	@Autowired
	private OrganizationLookup organizationLookup;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	@MockitoBean
	private EmailSender emailSender;

	private Realm acmeRealm;
	private UUID orgAId;
	private String orgAPublicId;
	private UUID orgBId;
	private UUID orgARoleAdminId;
	private UUID orgBRoleId;
	private OAuth2Client allowedClient;
	private OAuth2Client restrictedClient;

	@BeforeEach
	void setUp() {
		reset(emailSender);
		String suffix = UUID.randomUUID().toString().substring(0, 8);
		acmeRealm = realmService.create("orginv-" + suffix, "Acme Org Inv");
		enableSmtp(acmeRealm);

		orgAPublicId = "org_" + suffix + "AaBbCcDd";
		orgAId = insertOrganization(acmeRealm.id(), orgAPublicId, "acme-org", "Acme Corp", "https://cdn.acme.example/logo.png", true);
		orgBId = insertOrganization(acmeRealm.id(), "org_" + suffix + "EeFfGgHh", "other-org", "Other Corp", null, false);
		orgARoleAdminId = insertOrgRole(acmeRealm.id(), orgAId, "org-admin");
		orgBRoleId = insertOrgRole(acmeRealm.id(), orgBId, "other-role");
		insertOrgConnection(acmeRealm.id(), orgAId, "PASSWORD", true);
		insertOrgConnection(acmeRealm.id(), orgAId, "PASSKEY", false);

		allowedClient = createClient(acmeRealm.id(), "allowed-" + suffix, "Allowed Portal");
		restrictedClient = createClient(acmeRealm.id(), "restricted-" + suffix, "Restricted Portal");
		insertOrgApplication(acmeRealm.id(), orgAId, allowedClient.id());
	}

	@AfterEach
	void tearDown() {
		SecurityContextHolder.clearContext();
		if (acmeRealm != null) {
			cleanupRealm(acmeRealm.id());
			realmService.delete(acmeRealm.id());
		}
	}

	private void cleanupRealm(UUID realmId) {
		jdbcClient.sql("DELETE FROM user_invitation_org_roles WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM user_invitation_roles WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM user_invitations WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM organization_member_roles WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM organization_members WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM organization_applications WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM organization_connections WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM organization_roles WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM organizations WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM credentials WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM users WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM realm_smtp_settings WHERE realm_id = :r").param("r", realmId).update();
		jdbcClient.sql("DELETE FROM realm_email_templates WHERE realm_id = :r").param("r", realmId).update();
	}

	@Test
	void orgInviteValidatesClientConnectionAndCrossOrgRolesAndStaysIsolatedFromRealmInvites() {
		// Required clientId
		assertThatThrownBy(() -> invitationService.createOrgInvitation(
				acmeRealm, orgAId, "u@acme.example", List.of(), null, null, null, "admin", "127.0.0.1", "JUnit"))
				.isInstanceOf(IllegalArgumentException.class);

		// Disallowed client rejected (per_app_access_enabled = true on orgA)
		assertThatThrownBy(() -> invitationService.createOrgInvitation(
				acmeRealm, orgAId, "u@acme.example", List.of(), restrictedClient.clientId(), null, null, "admin", "127.0.0.1", "JUnit"))
				.isInstanceOf(OrganizationValidationException.class);

		// Disabled connection rejected
		assertThatThrownBy(() -> invitationService.createOrgInvitation(
				acmeRealm, orgAId, "u@acme.example", List.of(), allowedClient.clientId(), "passkey", null, "admin", "127.0.0.1", "JUnit"))
				.isInstanceOf(OrganizationValidationException.class);

		// Cross-org role injection rejected
		assertThatThrownBy(() -> invitationService.createOrgInvitation(
				acmeRealm, orgAId, "u@acme.example", List.of(orgBRoleId), allowedClient.clientId(), "password", null, "admin", "127.0.0.1", "JUnit"))
				.isInstanceOfAny(OrganizationRoleNotFoundException.class, OrganizationValidationException.class, IllegalArgumentException.class);

		// Valid org invitation succeeds & renders organization display name in email
		IssuedUserInvitation issued = invitationService.createOrgInvitation(
				acmeRealm,
				orgAId,
				"member@acme.example",
				List.of(orgARoleAdminId),
				allowedClient.clientId(),
				"password",
				null,
				"admin",
				"127.0.0.1",
				"JUnit"
		);

		ArgumentCaptor<String> htmlCaptor = ArgumentCaptor.forClass(String.class);
		verify(emailSender).send(
				eq(acmeRealm.id()),
				eq("member@acme.example"),
				anyString(),
				anyString(),
				htmlCaptor.capture()
		);
		assertThat(htmlCaptor.getValue())
				.contains("Acme Corp")
				.contains("org-admin");

		// Top-level realm invitation list MUST exclude org invitations
		assertThat(invitationService.findPageByRealm(acmeRealm.id(), 0, 25).totalItems()).isZero();
		assertThat(invitationService.findPageByOrganization(acmeRealm.id(), orgAId, 0, 25).totalItems()).isEqualTo(1);
		assertThat(invitationService.findPageByOrganization(acmeRealm.id(), orgBId, 0, 25).totalItems()).isZero();

		// Realm revoke must NOT touch org invitations
		assertThatThrownBy(() -> invitationService.revokeInvitation(
				acmeRealm, issued.invitation().id(), null, "admin", "127.0.0.1", "JUnit"))
				.isInstanceOf(UserInvitationNotFoundException.class);

		// Batch over 5 rejected
		List<InvitationRequest> tooMany = List.of(
				new InvitationRequest("b1@acme.example", List.of()),
				new InvitationRequest("b2@acme.example", List.of()),
				new InvitationRequest("b3@acme.example", List.of()),
				new InvitationRequest("b4@acme.example", List.of()),
				new InvitationRequest("b5@acme.example", List.of()),
				new InvitationRequest("b6@acme.example", List.of())
		);
		assertThatThrownBy(() -> invitationService.createOrgInvitationsBatch(
				acmeRealm, orgAId, tooMany, allowedClient.clientId(), null, null, "admin", "127.0.0.1", "JUnit"))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void newUserAcceptsOrgInvitationCreatesMembershipAndAssignsOrgRoles() {
		IssuedUserInvitation issued = invitationService.createOrgInvitation(
				acmeRealm,
				orgAId,
				"newmember@acme.example",
				List.of(orgARoleAdminId),
				allowedClient.clientId(),
				"password",
				null,
				"admin",
				"127.0.0.1",
				"JUnit"
		);

		InvitationAcceptanceDetails details = invitationService.inspectInvitation(acmeRealm, issued.rawToken());
		assertThat(details.isOrganizationInvitation()).isTrue();
		assertThat(details.organizationPublicId()).isEqualTo(orgAPublicId);
		assertThat(details.organizationDisplayName()).isEqualTo("Acme Corp");
		assertThat(details.organizationLogoUrl()).isEqualTo("https://cdn.acme.example/logo.png");
		assertThat(details.existingAccount()).isFalse();
		assertThat(details.invitation().roleNames()).containsExactly("org-admin");

		AcceptInvitationResult result = invitationService.acceptInvitation(
				acmeRealm, issued.rawToken(), "newmember", "New", "Member", NEW_USER_PASSWORD, "127.0.0.1", "JUnit");

		assertThat(result.user().emailVerified()).isTrue();
		assertThat(organizationLookup.isDirectMember(acmeRealm.id(), orgAId, result.user().id())).isTrue();
		assertThat(organizationLookup.findEffectiveOrgRoleNames(acmeRealm.id(), orgAId, result.user().id()))
				.containsExactly("org-admin");
		assertThat(result.redirectUrl()).doesNotContain(issued.rawToken());
	}

	@Test
	void existingUserMustProveIdentityViaPasswordOrMatchingSessionWithoutOverwritingPassword() {
		User existingUser = userService.create(acmeRealm.id(), "existing.user", "existing@acme.example", "Existing", "User");
		credentialService.setPassword(acmeRealm.id(), existingUser.id(), EXISTING_PASSWORD);

		IssuedUserInvitation issued = invitationService.createOrgInvitation(
				acmeRealm,
				orgAId,
				"existing@acme.example",
				List.of(orgARoleAdminId),
				allowedClient.clientId(),
				null,
				null,
				"admin",
				"127.0.0.1",
				"JUnit"
		);

		// Anonymous inspect exposes existingAccount=true without authenticatedUsername
		InvitationAcceptanceDetails anonInspect = invitationService.inspectInvitation(acmeRealm, issued.rawToken(), null);
		assertThat(anonInspect.existingAccount()).isTrue();
		assertThat(anonInspect.authenticatedUsername()).isNull();

		// Authenticated matching inspect exposes authenticatedUsername
		InvitationAcceptanceDetails authInspect = invitationService.inspectInvitation(acmeRealm, issued.rawToken(), existingUser.id());
		assertThat(authInspect.existingAccount()).isTrue();
		assertThat(authInspect.authenticatedUsername()).isEqualTo("existing.user");

		// New-account accept path refuses to overwrite existing account
		assertThatThrownBy(() -> invitationService.acceptInvitation(
				acmeRealm, issued.rawToken(), "other", "Other", "Name", NEW_USER_PASSWORD, "127.0.0.1", "JUnit"))
				.isInstanceOf(UserInvitationConflictException.class);

		// Wrong password proof rejected and token NOT consumed
		assertThatThrownBy(() -> invitationService.acceptOrgInvitationForExistingUser(
				acmeRealm, issued.rawToken(), null, "WrongPassword-123!", "127.0.0.1", "JUnit"))
				.isInstanceOf(OrganizationAccessDeniedException.class);
		assertThat(organizationLookup.isDirectMember(acmeRealm.id(), orgAId, existingUser.id())).isFalse();
		assertThat(invitationService.inspectInvitation(acmeRealm, issued.rawToken()).invitation().status())
				.isEqualTo(InvitationStatus.PENDING);

		// Valid password proof consumes token, attaches membership & org role, keeps original password
		AcceptInvitationResult accepted = invitationService.acceptOrgInvitationForExistingUser(
				acmeRealm, issued.rawToken(), null, EXISTING_PASSWORD, "127.0.0.1", "JUnit");
		assertThat(accepted.user().id()).isEqualTo(existingUser.id());
		assertThat(organizationLookup.isDirectMember(acmeRealm.id(), orgAId, existingUser.id())).isTrue();
		assertThat(organizationLookup.findEffectiveOrgRoleNames(acmeRealm.id(), orgAId, existingUser.id()))
				.containsExactly("org-admin");
		assertThat(credentialService.verifyPassword(acmeRealm.id(), existingUser.id(), EXISTING_PASSWORD)).isTrue();

		// Replay rejected
		assertThatThrownBy(() -> invitationService.acceptOrgInvitationForExistingUser(
				acmeRealm, issued.rawToken(), existingUser.id(), null, "127.0.0.1", "JUnit"))
				.isInstanceOf(InvalidInvitationTokenException.class);

		// Also verify authenticated session match path via InvitationAcceptController
		IssuedUserInvitation secondInvite = invitationService.createOrgInvitation(
				acmeRealm,
				orgBId,
				"existing@acme.example",
				List.of(orgBRoleId),
				allowedClient.clientId(),
				null,
				null,
				"admin",
				"127.0.0.1",
				"JUnit"
		);
		WardenUserDetails principal = new WardenUserDetails(
				acmeRealm.id(), existingUser.id(), existingUser.username(), "", true, List.of("user"));
		SecurityContextHolder.getContext().setAuthentication(
				new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities()));

		RealmContext.callWith(acmeRealm, () -> {
			MockHttpServletResponse getResp = new MockHttpServletResponse();
			ConcurrentModel getModel = new ConcurrentModel();
			String view = invitationAcceptController.acceptForm(
					secondInvite.rawToken(),
					new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "test-csrf"),
					new MockHttpServletRequest(),
					getResp,
					getModel
			);
			assertThat(view).isEqualTo("pages/invitation_accept");
			assertThat(getResp.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
			assertThat(getResp.getHeader("Cache-Control")).isEqualTo("no-store");
			assertThat(getModel.get("isOrganizationInvitation")).isEqualTo(true);
			assertThat(getModel.get("existingAccount")).isEqualTo(true);
			assertThat(getModel.get("authenticatedUsername")).isEqualTo("existing.user");
			assertThat(getModel.get("assignedRoleNames")).isEqualTo(List.of("other-role"));

			MockHttpServletResponse postResp = new MockHttpServletResponse();
			String redirect = invitationAcceptController.accept(
					secondInvite.rawToken(),
					"",
					"",
					"",
					"",
					"",
					new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "test-csrf"),
					new MockHttpServletRequest(),
					postResp,
					new RedirectAttributesModelMap(),
					new ConcurrentModel()
			);
			assertThat(redirect).startsWith("redirect:");
			assertThat(organizationLookup.isDirectMember(acmeRealm.id(), orgBId, existingUser.id())).isTrue();
			assertThat(organizationLookup.findEffectiveOrgRoleNames(acmeRealm.id(), orgBId, existingUser.id()))
					.containsExactly("other-role");
			return null;
		});
	}

	@Test
	void restApiManagesOrgInvitationsWithoutExposingTokensAndLogsSingleAudit() throws Exception {
		MockMvc apiMvc = MockMvcBuilders.standaloneSetup(orgInvitationApiController)
				.setControllerAdvice(new AdminApiExceptionHandler())
				.build();
		Authentication auth = new UsernamePasswordAuthenticationToken("client:master:admin-cli", "n/a", List.of());

		String payload = """
				{
				  "email": "rest-org@acme.example",
				  "orgRoleIds": ["%s"],
				  "clientId": "%s",
				  "connectionKey": "password"
				}
				""".formatted(orgARoleAdminId, allowedClient.clientId());

		MvcResult created = apiMvc.perform(post("/api/v1/realms/{realm}/organizations/{orgId}/invitations",
						acmeRealm.name(), orgAPublicId)
						.principal(auth)
						.contentType(MediaType.APPLICATION_JSON)
						.content(payload))
				.andExpect(status().isCreated())
				.andExpect(header().exists("Location"))
				.andExpect(jsonPath("$.email").value("rest-org@acme.example"))
				.andExpect(jsonPath("$.organizationId").value(orgAId.toString()))
				.andExpect(jsonPath("$.connectionKey").value("password"))
				.andExpect(jsonPath("$.orgRoleNames[0]").value("org-admin"))
				.andExpect(jsonPath("$.tokenHash").doesNotExist())
				.andExpect(jsonPath("$.rawToken").doesNotExist())
				.andReturn();

		String location = created.getResponse().getHeader("Location");
		assertThat(location).isNotNull();
		String idStr = location.substring(location.lastIndexOf('/') + 1);

		apiMvc.perform(get("/api/v1/realms/{realm}/organizations/{orgId}/invitations",
						acmeRealm.name(), orgAPublicId))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalItems").value(1));

		jdbcClient.sql("UPDATE user_invitations SET last_sent_at = :past WHERE id = :id")
				.param("past", Timestamp.from(Instant.now().minusSeconds(65)))
				.param("id", UUID.fromString(idStr))
				.update();

		apiMvc.perform(post("/api/v1/realms/{realm}/organizations/{orgId}/invitations/{id}/resend",
						acmeRealm.name(), orgAPublicId, idStr)
						.principal(auth))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.tokenHash").doesNotExist())
				.andExpect(jsonPath("$.rawToken").doesNotExist());

		apiMvc.perform(delete("/api/v1/realms/{realm}/organizations/{orgId}/invitations/{id}",
						acmeRealm.name(), orgAPublicId, idStr)
						.principal(auth))
				.andExpect(status().isNoContent());

		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.USER_INVITED)).hasSize(1);
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.USER_INVITATION_RESENT)).hasSize(1);
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.USER_INVITATION_REVOKED)).hasSize(1);
	}

	private void enableSmtp(Realm realm) {
		realmSmtpService.saveSettings(
				realm.id(), true, "smtp.example.test", 587, "mailer", "secret",
				"no-reply@example.test", "Warden", true, false);
	}

	private OAuth2Client createClient(UUID realmId, String clientId, String clientName) {
		return oauth2ClientService.create(
				realmId,
				clientId,
				new OAuth2ClientSettings(
						clientName,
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
						clientName,
						List.of(),
						"https://portal.acme.example/login",
						null,
						null,
						null,
						null
				)
		).client();
	}

	private UUID insertOrganization(
			UUID realmId,
			String publicId,
			String name,
			String displayName,
			String logoUrl,
			boolean perAppAccessEnabled
	) {
		UUID id = UUID.randomUUID();
		Timestamp now = Timestamp.from(Instant.now());
		jdbcClient.sql("""
				INSERT INTO organizations (
				    id, public_id, realm_id, name, display_name, logo_url,
				    third_party_access_policy, per_app_access_enabled, created_at, updated_at
				)
				VALUES (:id, :publicId, :realmId, :name, :displayName, :logoUrl, 'BLOCK', :perApp, :now, :now)
				""")
				.param("id", id)
				.param("publicId", publicId)
				.param("realmId", realmId)
				.param("name", name)
				.param("displayName", displayName)
				.param("logoUrl", logoUrl)
				.param("perApp", perAppAccessEnabled)
				.param("now", now)
				.update();
		return id;
	}

	@Test
	void existingUserOrgInvitationPasswordProofEnforcesBruteForceLockout() {
		enableSmtp(acmeRealm);
		realmService.updateSecurityPolicy(acmeRealm.id(), 8, false, false, false, false, true, 3, 900);
		Realm updatedRealm = realmService.getById(acmeRealm.id());

		User victim = userService.create(acmeRealm.id(), "invite.victim", "victim@acme.example", "Vic", "Tim");
		credentialService.setPassword(acmeRealm.id(), victim.id(), EXISTING_PASSWORD);

		IssuedUserInvitation issued = invitationService.createOrgInvitation(
				updatedRealm,
				orgAId,
				"victim@acme.example",
				List.of(orgARoleAdminId),
				allowedClient.clientId(),
				null,
				null,
				"admin",
				"127.0.0.1",
				"JUnit"
		);

		// Repeated wrong passwords increment failed login attempts and lock the account after threshold (3).
		for (int i = 0; i < 3; i++) {
			String wrongPassword = "WrongPassword-" + i + "!";
			assertThatThrownBy(() -> invitationService.acceptOrgInvitationForExistingUser(
					updatedRealm, issued.rawToken(), null, wrongPassword, "203.0.113.77", "JUnit", allowedClient.clientId()))
					.isInstanceOf(OrganizationAccessDeniedException.class);
		}

		User lockedUser = userService.getById(acmeRealm.id(), victim.id());
		assertThat(lockedUser.failedLoginAttempts()).isGreaterThanOrEqualTo(3);
		assertThat(lockedUser.isLocked(Instant.now())).isTrue();
		assertThat(auditActionsFor(acmeRealm.id(), AuditAction.LOGIN_LOCKED)).isNotEmpty();

		// Even the correct password must be rejected while account is locked.
		assertThatThrownBy(() -> invitationService.acceptOrgInvitationForExistingUser(
				updatedRealm, issued.rawToken(), null, EXISTING_PASSWORD, "203.0.113.77", "JUnit", allowedClient.clientId()))
				.isInstanceOf(OrganizationAccessDeniedException.class);
		assertThat(organizationLookup.isDirectMember(acmeRealm.id(), orgAId, victim.id())).isFalse();
	}

	private UUID insertOrgRole(UUID realmId, UUID orgId, String name) {
		UUID id = UUID.randomUUID();
		Timestamp now = Timestamp.from(Instant.now());
		jdbcClient.sql("""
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

	private void insertOrgConnection(UUID realmId, UUID orgId, String connectionType, boolean enabled) {
		Timestamp now = Timestamp.from(Instant.now());
		jdbcClient.sql("""
				INSERT INTO organization_connections (id, realm_id, organization_id, connection_type, idp_id, enabled, created_at, updated_at)
				VALUES (:id, :realmId, :orgId, :type, NULL, :enabled, :now, :now)
				""")
				.param("id", UUID.randomUUID())
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("type", connectionType)
				.param("enabled", enabled)
				.param("now", now)
				.update();
	}

	private void insertOrgApplication(UUID realmId, UUID orgId, UUID registeredClientId) {
		jdbcClient.sql("""
				INSERT INTO organization_applications (realm_id, organization_id, registered_client_id, created_at)
				VALUES (:realmId, :orgId, :clientId, :now)
				""")
				.param("realmId", realmId)
				.param("orgId", orgId)
				.param("clientId", registeredClientId)
				.param("now", Timestamp.from(Instant.now()))
				.update();
	}

	private List<AuditLog> auditActionsFor(UUID realmId, AuditAction action) {
		return auditLogService.findPageByRealm(realmId, action.name(), 0, 50).items();
	}

}
