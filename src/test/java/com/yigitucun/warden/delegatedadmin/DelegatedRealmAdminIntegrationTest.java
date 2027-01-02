package com.yigitucun.warden.delegatedadmin;

import java.nio.charset.StandardCharsets;
import java.util.List;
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
import com.yigitucun.warden.delegatedadmin.application.DelegatedAdminValidationException;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminService;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.mfa.application.TotpMfaService;
import com.yigitucun.warden.mfa.application.TotpService;
import com.yigitucun.warden.realmconfig.application.RealmExportFormat;
import com.yigitucun.warden.realmconfig.application.RealmExportService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.MfaPolicy;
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
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class DelegatedRealmAdminIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "Strong-Admin-Password-123!";
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final Pattern INLINE_SCRIPT_PATTERN =
			Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN =
			Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_PATTERN =
			Pattern.compile("\\sstyle\\s*=", Pattern.CASE_INSENSITIVE);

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
	private DelegatedRealmAdminService delegatedRealmAdminService;

	@Autowired
	private TotpMfaService totpMfaService;

	@Autowired
	private TotpService totpService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private RealmExportService realmExportService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm realmA;
	private Realm realmB;
	private User superAdmin;
	private User delegatedAdminUser;
	private User delegatedViewerUser;
	private User regularMasterUser;
	private User realmAUser;
	private OAuth2ClientWithSecret realmAClient;
	private OAuth2ClientWithSecret masterApiClient;
	private OAuth2ClientWithSecret realmAApiClient;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.realmA = this.realmService.create("realm-a", "Realm Alpha");
		this.realmB = this.realmService.create("realm-b", "Realm Beta");

		Role adminRole = this.roleService.findByName(this.masterRealm.id(), Role.ADMIN_ROLE_NAME)
				.orElseGet(() -> this.roleService.create(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "Global Admin"));

		this.superAdmin = createUser(this.masterRealm.id(), "super-admin", "super@warden.test");
		this.roleService.assignRoleToUser(this.masterRealm.id(), this.superAdmin.id(), adminRole.id());

		this.delegatedAdminUser = createUser(this.masterRealm.id(), "alpha-admin", "alpha-admin@warden.test");
		this.delegatedViewerUser = createUser(this.masterRealm.id(), "alpha-viewer", "alpha-viewer@warden.test");
		this.regularMasterUser = createUser(this.masterRealm.id(), "regular-master", "regular@warden.test");

		this.realmAUser = createUser(this.realmA.id(), "alice", "alice@alpha.test");
		this.userService.updateMetadata(
				this.realmA.id(),
				this.realmAUser.id(),
				"{\"plan\":\"pro\"}",
				"{\"internalSecret\":\"super-secret-value-999\"}"
		);

		this.realmAClient = this.clientService.create(
				this.realmA.id(),
				"alpha-web",
				new OAuth2ClientSettings(
						"Alpha Web",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE, OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN),
						List.of("https://alpha.test/callback"),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						900,
						3600
				)
		);

		this.masterApiClient = this.clientService.create(
				this.masterRealm.id(),
				"master-api-client",
				new OAuth2ClientSettings(
						"Master API",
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
		this.realmAApiClient = this.clientService.create(
				this.realmA.id(),
				"realm-a-api-client",
				new OAuth2ClientSettings(
						"Realm A API",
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
	}

	@AfterEach
	void tearDown() {
		this.realmService.updateMfaPolicy(this.masterRealm.id(), MfaPolicy.NEVER);
		this.realmService.updateEmailMfaConfig(
				this.masterRealm.id(), false, Realm.DEFAULT_EMAIL_MFA_CODE_LENGTH, Realm.DEFAULT_EMAIL_MFA_CODE_LIFETIME_MINUTES);
		this.jdbcClient.sql("DELETE FROM email_mfa_challenges").update();
		this.jdbcClient.sql("DELETE FROM user_recovery_codes").update();
		this.jdbcClient.sql("DELETE FROM user_totp_credentials").update();
		this.jdbcClient.sql("DELETE FROM delegated_realm_admins").update();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM role_permissions WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM permissions WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_authorizations WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM jwk_keys WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM user_roles WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM roles WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM user_sessions WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM credentials WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM users WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.realmService.delete(realm.id());
			}
		}
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE actor_user_id IN (:ids)")
				.param("ids", List.of(
						this.superAdmin.id(),
						this.delegatedAdminUser.id(),
						this.delegatedViewerUser.id(),
						this.regularMasterUser.id()))
				.update();
		this.jdbcClient.sql("DELETE FROM user_sessions WHERE user_id IN (:ids)")
				.param("ids", List.of(
						this.superAdmin.id(),
						this.delegatedAdminUser.id(),
						this.delegatedViewerUser.id(),
						this.regularMasterUser.id()))
				.update();
		this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :realmId AND client_id IN ('master-api-client', 'master-web-mfa-test')")
				.param("realmId", this.masterRealm.id())
				.update();
		for (UUID userId : List.of(
				this.superAdmin.id(),
				this.delegatedAdminUser.id(),
				this.delegatedViewerUser.id(),
				this.regularMasterUser.id())) {
			this.jdbcClient.sql("DELETE FROM user_roles WHERE user_id = :id").param("id", userId).update();
			this.jdbcClient.sql("DELETE FROM credentials WHERE user_id = :id").param("id", userId).update();
			this.jdbcClient.sql("DELETE FROM users WHERE id = :id").param("id", userId).update();
		}
	}

	@Test
	void realmAdminCanManageAssignedRealmAndIsStrictlyBlockedFromEscalation() throws Exception {
		// Service rejects targeting master realm or assigning a non-master user
		assertThatThrownBy(() -> this.delegatedRealmAdminService.grant(
				this.masterRealm.id(), this.delegatedAdminUser.id(),
				DelegatedAdminAccessLevel.REALM_ADMIN, this.superAdmin.id()))
				.isInstanceOf(DelegatedAdminValidationException.class);
		assertThatThrownBy(() -> this.delegatedRealmAdminService.grant(
				this.realmA.id(), this.realmAUser.id(),
				DelegatedAdminAccessLevel.REALM_ADMIN, this.superAdmin.id()))
				.isInstanceOf(DelegatedAdminValidationException.class);

		// Super Admin assigns alpha-admin to Realm A via UI endpoint and checks CSP
		Cookie superCookie = login("super-admin");
		MvcResult managementPage = this.mockMvc.perform(get("/admin/realms/realm-a/delegated-admins")
						.cookie(superCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Delegated Admins")))
				.andReturn();
		assertStrictCspMarkup(managementPage.getResponse().getContentAsString());

		this.mockMvc.perform(post("/admin/realms/realm-a/delegated-admins")
						.cookie(superCookie)
						.with(csrf())
						.param("userId", this.delegatedAdminUser.id().toString())
						.param("accessLevel", "REALM_ADMIN"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/realm-a/delegated-admins"));

		// Verify regular non-admin master user is still blocked
		Cookie regularCookie = login("regular-master");
		this.mockMvc.perform(get("/admin").cookie(regularCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/realms/realm-a").cookie(regularCookie))
				.andExpect(status().isForbidden());

		// Delegated REALM_ADMIN logs in and hits /admin -> redirected to /admin/realms/realm-a
		Cookie adminCookie = login("alpha-admin");
		this.mockMvc.perform(get("/admin").cookie(adminCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/realm-a"));

		// /admin/realms and switcher show ONLY assigned realm-a (never realm-b or master)
		this.mockMvc.perform(get("/admin/realms").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("realm-a")))
				.andExpect(content().string(not(containsString("realm-b"))))
				.andExpect(content().string(not(containsString(">master<"))));
		this.mockMvc.perform(get("/admin/realms/search").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("realm-a")))
				.andExpect(content().string(not(containsString("realm-b"))))
				.andExpect(content().string(not(containsString("master"))));

		// Can read & mutate Realm A: overview, users, Slice 1 metadata & claim templates, Slice 2 permissions
		MvcResult delegatedOverview = this.mockMvc.perform(get("/admin?realm=realm-a").cookie(adminCookie))
				.andExpect(status().isOk())
				.andReturn();
		String delegatedOverviewHtml = delegatedOverview.getResponse().getContentAsString();
		String delegatedSidebar = delegatedOverviewHtml.substring(
				delegatedOverviewHtml.indexOf("<aside id=\"sidebar\""),
				delegatedOverviewHtml.indexOf("</aside>"));
		assertThat(delegatedSidebar)
				.contains("data-sidebar-group=\"directory\"")
				.contains("data-sidebar-group=\"applications\"")
				.contains("data-sidebar-group=\"security\"")
				.contains("data-sidebar-group=\"monitoring\"")
				.contains("data-sidebar-group=\"configuration\"")
				.doesNotContain("data-sidebar-section=\"global\"")
				.doesNotContain("href=\"/admin/realms\"")
				.doesNotContain("delegated-admins");
		this.mockMvc.perform(post("/admin/realms/realm-a/users/" + this.realmAUser.id() + "/metadata")
						.cookie(adminCookie)
						.with(csrf())
						.param("publicMetadata", "{\"plan\":\"enterprise\"}")
						.param("privateMetadata", "{\"tier\":\"vip\"}"))
				.andExpect(status().is3xxRedirection());
		this.mockMvc.perform(post("/admin/realms/realm-a/clients/" + this.realmAClient.client().id() + "/claim-templates")
						.cookie(adminCookie)
						.with(csrf())
						.param("claimName", "plan")
						.param("source", "USER_PUBLIC_METADATA")
						.param("path", "plan")
						.param("target", "ACCESS_TOKEN"))
				.andExpect(status().is3xxRedirection());
		this.mockMvc.perform(post("/admin/realms/realm-a/permissions")
						.cookie(adminCookie)
						.with(csrf())
						.param("name", "invoices:read")
						.param("description", "Read invoices"))
				.andExpect(status().is3xxRedirection());

		// Cross-realm import guard: uploading Realm B export to Realm A endpoint is rejected
		String realmBExport = this.realmExportService.export(this.realmB.id(), RealmExportFormat.JSON);
		MockMultipartFile crossRealmFile = new MockMultipartFile(
				"file", "realm-b.json", MediaType.APPLICATION_JSON_VALUE,
				realmBExport.getBytes(StandardCharsets.UTF_8));
		this.mockMvc.perform(multipart("/admin/realms/realm-a/import")
						.file(crossRealmFile)
						.cookie(adminCookie)
						.with(csrf())
						.param("strategy", "UPSERT"))
				.andExpect(status().isUnprocessableContent());

		// Privilege-escalation matrix: ALL must return 403
		this.mockMvc.perform(get("/admin/realms/realm-b").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/realms/realm-b/users").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/realm-b/permissions")
						.cookie(adminCookie).with(csrf()).param("name", "hack:all"))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin?realm=realm-b").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/realms/master").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/realms/master/users").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/realms/%6daster").cookie(adminCookie))
				.andExpect(result -> assertThat(result.getResponse().getStatus()).isIn(400, 403));
		this.mockMvc.perform(get("/admin/realms/new").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms")
						.cookie(adminCookie).with(csrf())
						.param("name", "rogue-realm").param("displayName", "Rogue"))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(delete("/admin/realms/realm-a")
						.cookie(adminCookie).with(csrf()))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/realm-a/delete")
						.cookie(adminCookie).with(csrf()))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/realm-a/status")
						.cookie(adminCookie).with(csrf()).param("enabled", "false"))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/realms/realm-a/delegated-admins").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/realm-a/delegated-admins")
						.cookie(adminCookie).with(csrf())
						.param("userId", this.regularMasterUser.id().toString())
						.param("accessLevel", "REALM_ADMIN"))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/mfa").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/attack-protection").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/security-center").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/email-templates").cookie(adminCookie))
				.andExpect(status().isForbidden());
	}

	@Test
	void realmViewerIsStrictlyReadOnlyAndCannotAccessSecretsOrExport() throws Exception {
		this.delegatedRealmAdminService.grant(
				this.realmA.id(), this.delegatedViewerUser.id(),
				DelegatedAdminAccessLevel.REALM_VIEWER, this.superAdmin.id());

		Cookie viewerCookie = login("alpha-viewer");

		// Can GET allowed Realm A views
		this.mockMvc.perform(get("/admin/realms/realm-a/users").cookie(viewerCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Read-only")));
		this.mockMvc.perform(get("/admin/realms/realm-a/roles").cookie(viewerCookie))
				.andExpect(status().isOk());
		this.mockMvc.perform(get("/admin/realms/realm-a/permissions").cookie(viewerCookie))
				.andExpect(status().isOk());
		this.mockMvc.perform(get("/admin/realms/realm-a/clients").cookie(viewerCookie))
				.andExpect(status().isOk());
		this.mockMvc.perform(get("/admin/realms/realm-a/audit-logs").cookie(viewerCookie))
				.andExpect(status().isOk());

		// private_metadata redacted in both metadata and raw-json tabs
		this.mockMvc.perform(get("/admin/realms/realm-a/users/" + this.realmAUser.id() + "?tab=metadata")
						.cookie(viewerCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("super-secret-value-999"))));
		this.mockMvc.perform(get("/admin/realms/realm-a/users/" + this.realmAUser.id() + "?tab=raw-json")
						.cookie(viewerCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("[REDACTED]")))
				.andExpect(content().string(not(containsString("super-secret-value-999"))));

		// Secret-sensitive export is blocked
		this.mockMvc.perform(get("/admin/realms/realm-a/export?format=json").cookie(viewerCookie))
				.andExpect(status().isForbidden());

		// ALL mutating HTTP methods are blocked centrally with 403
		this.mockMvc.perform(post("/admin/realms/realm-a/users")
						.cookie(viewerCookie).with(csrf())
						.param("username", "should-fail"))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/realm-a/users/" + this.realmAUser.id() + "/metadata")
						.cookie(viewerCookie).with(csrf())
						.param("publicMetadata", "{}")
						.param("privateMetadata", "{}"))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/realm-a/permissions")
						.cookie(viewerCookie).with(csrf())
						.param("name", "nope:read"))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/realm-a/keys/rotate")
						.cookie(viewerCookie).with(csrf()))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(delete("/admin/realms/realm-a/users/" + this.realmAUser.id())
						.cookie(viewerCookie).with(csrf()))
				.andExpect(status().isForbidden());
	}

	@Test
	void revocationTakesEffectImmediatelyForActiveSession() throws Exception {
		this.delegatedRealmAdminService.grant(
				this.realmA.id(), this.delegatedAdminUser.id(),
				DelegatedAdminAccessLevel.REALM_ADMIN, this.superAdmin.id());

		Cookie adminCookie = login("alpha-admin");
		this.mockMvc.perform(get("/admin/realms/realm-a/users").cookie(adminCookie))
				.andExpect(status().isOk());

		// Super Admin revokes the grant while alpha-admin's HTTP session is still open
		this.delegatedRealmAdminService.revoke(this.realmA.id(), this.delegatedAdminUser.id());

		// Very next request MUST return 403 immediately
		this.mockMvc.perform(get("/admin/realms/realm-a/users").cookie(adminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin").cookie(adminCookie))
				.andExpect(status().isForbidden());
	}

	@Test
	void masterAdminsOnlyMfaPolicyEnforcesMfaForDelegatedAdmins() throws Exception {
		this.realmService.updateMfaPolicy(this.masterRealm.id(), MfaPolicy.ADMINS_ONLY);
		this.delegatedRealmAdminService.grant(
				this.realmA.id(), this.delegatedAdminUser.id(),
				DelegatedAdminAccessLevel.REALM_ADMIN, this.superAdmin.id());

		// Login redirects delegated admin to mandatory MFA enrollment
		MvcResult loginResult = this.mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "alpha-admin")
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(loginResult.getResponse().getRedirectedUrl())
				.contains("/realms/master/account/security?mfaRequired");

		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		// MfaEnforcementFilter blocks /admin/realms/realm-a until MFA is enrolled
		this.mockMvc.perform(get("/admin/realms/realm-a").cookie(sessionCookie))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/account/security?mfaRequired"));

		// P2-2: OAuth2 chain MfaEnforcementFilter MUST ALSO block /realms/master/oauth2/authorize for delegated admins
		this.clientService.create(
				this.masterRealm.id(),
				"master-web-mfa-test",
				new OAuth2ClientSettings(
						"Master Web MFA Test",
						List.of(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC),
						List.of(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE),
						List.of("https://master-app.test/callback"),
						List.of(),
						List.of("openid", "profile"),
						true,
						false,
						900,
						3600
				)
		);
		this.mockMvc.perform(get("/realms/master/oauth2/authorize")
						.cookie(sessionCookie)
						.accept(MediaType.TEXT_HTML)
						.queryParam("response_type", "code")
						.queryParam("client_id", "master-web-mfa-test")
						.queryParam("redirect_uri", "https://master-app.test/callback")
						.queryParam("scope", "openid")
						.queryParam("state", "delegated-mfa-check")
						.queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
						.queryParam("code_challenge_method", "S256"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/realms/master/account/security?mfaRequired"));
	}

	@Test
	void restApiCrudIsMasterOnlyAndEmitsAuditLogs() throws Exception {
		String masterToken = obtainClientToken(this.masterRealm.name(), this.masterApiClient);
		String realmAToken = obtainClientToken(this.realmA.name(), this.realmAApiClient);

		// Non-master M2M token is rejected with 403
		this.mockMvc.perform(get("/api/v1/realms/realm-a/delegated-admins")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + realmAToken))
				.andExpect(status().isForbidden());

		// Master target and non-master user rejected with 422
		this.mockMvc.perform(post("/api/v1/realms/master/delegated-admins")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"userId\":\"" + this.delegatedAdminUser.id() + "\",\"accessLevel\":\"REALM_ADMIN\"}"))
				.andExpect(status().isUnprocessableContent());
		this.mockMvc.perform(post("/api/v1/realms/realm-a/delegated-admins")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"userId\":\"" + this.realmAUser.id() + "\",\"accessLevel\":\"REALM_ADMIN\"}"))
				.andExpect(status().isUnprocessableContent());

		// Create -> 201
		this.mockMvc.perform(post("/api/v1/realms/realm-a/delegated-admins")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"userId\":\"" + this.delegatedAdminUser.id() + "\",\"accessLevel\":\"REALM_ADMIN\"}"))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.LOCATION,
						"/api/v1/realms/realm-a/delegated-admins/" + this.delegatedAdminUser.id()))
				.andExpect(jsonPath("$.accessLevel").value("REALM_ADMIN"))
				.andExpect(jsonPath("$.username").value("alpha-admin"));

		// Duplicate -> 409
		this.mockMvc.perform(post("/api/v1/realms/realm-a/delegated-admins")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"userId\":\"" + this.delegatedAdminUser.id() + "\",\"accessLevel\":\"REALM_VIEWER\"}"))
				.andExpect(status().isConflict());

		// List -> 200
		this.mockMvc.perform(get("/api/v1/realms/realm-a/delegated-admins")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[0].userId").value(this.delegatedAdminUser.id().toString()));

		// Update via PUT & PATCH
		this.mockMvc.perform(put("/api/v1/realms/realm-a/delegated-admins/" + this.delegatedAdminUser.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"accessLevel\":\"REALM_VIEWER\"}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.accessLevel").value("REALM_VIEWER"));

		this.mockMvc.perform(patch("/api/v1/realms/realm-a/delegated-admins/" + this.delegatedAdminUser.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken)
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"accessLevel\":\"REALM_ADMIN\"}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.accessLevel").value("REALM_ADMIN"));

		// Delete -> 204
		this.mockMvc.perform(delete("/api/v1/realms/realm-a/delegated-admins/" + this.delegatedAdminUser.id())
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + masterToken))
				.andExpect(status().isNoContent());

		// Verify audit events recorded
		List<String> actions = this.auditLogService.findPageByRealm(this.realmA.id(), null, 0, 50)
				.items().stream()
				.map(AuditLog::action)
				.toList();
		assertThat(actions).contains(
				AuditAction.DELEGATED_ADMIN_GRANTED.name(),
				AuditAction.DELEGATED_ADMIN_UPDATED.name(),
				AuditAction.DELEGATED_ADMIN_REVOKED.name()
		);
	}

	@Test
	void delegatedRealmAdminUnderAdminsOnlySeesConsoleLinkBannerAndCannotDisableLastFactor() throws Exception {
		this.realmService.updateMfaPolicy(this.masterRealm.id(), MfaPolicy.ADMINS_ONLY);
		this.realmService.updateEmailMfaConfig(this.masterRealm.id(), true, 6, 5);
		this.userService.setEmailVerified(this.masterRealm.id(), this.delegatedAdminUser.id(), true);
		this.delegatedRealmAdminService.grant(
				this.realmA.id(),
				this.delegatedAdminUser.id(),
				DelegatedAdminAccessLevel.REALM_ADMIN,
				this.superAdmin.id()
		);

		Cookie delegatedCookie = login(this.delegatedAdminUser.username());

		// Without any MFA factor enrolled -> sees Admin Console link AND mandatory MFA banner
		this.mockMvc.perform(get("/realms/master/account/security").cookie(delegatedCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Admin Console")))
				.andExpect(content().string(containsString("Two-factor authentication required")));

		// Session holding an unassigned realm slug falls back to /admin (not the unassigned realm)
		this.mockMvc.perform(get("/realms/master/account/security")
						.cookie(delegatedCookie)
						.sessionAttr("WARDEN_ADMIN_ACTIVE_REALM", "realm-b"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("href=\"/admin\"")))
				.andExpect(content().string(not(containsString("href=\"/admin/realms/realm-b\""))));

		// Enroll TOTP only -> cannot disable last TOTP factor
		String secret = this.totpMfaService.beginEnrollment(this.masterRealm, this.delegatedAdminUser).base32Secret();
		this.totpMfaService.confirmEnrollment(
				this.masterRealm.id(),
				this.delegatedAdminUser.id(),
				this.totpService.generateCurrentCode(secret, java.time.Instant.now())
		);
		this.mockMvc.perform(post("/realms/master/account/mfa/disable")
						.cookie(delegatedCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", PASSWORD))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Cannot disable your last remaining MFA factor")));
		assertThat(this.totpMfaService.isMfaEnabled(this.masterRealm.id(), this.delegatedAdminUser.id())).isTrue();

		// Switch to Email MFA only -> cannot disable last Email MFA factor
		this.userService.setEmailMfaEnabled(this.masterRealm.id(), this.delegatedAdminUser.id(), true);
		this.totpMfaService.disableMfa(this.masterRealm.id(), this.delegatedAdminUser.id());
		this.mockMvc.perform(post("/realms/master/account/mfa/email/disable")
						.cookie(delegatedCookie)
						.with(csrf())
						.header("HX-Request", "true")
						.param("currentPassword", PASSWORD))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Cannot disable your last remaining MFA factor")));
		assertThat(this.userService.getById(this.masterRealm.id(), this.delegatedAdminUser.id()).emailMfaEnabled()).isTrue();
	}

	private User createUser(UUID realmId, String username, String email) {
		User user = this.userService.create(realmId, username, email, username, "Test");
		this.credentialService.setPassword(realmId, user.id(), PASSWORD);
		return user;
	}

	private Cookie login(String username) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", username)
						.param("password", PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private String obtainClientToken(String realmSlug, OAuth2ClientWithSecret client) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/oauth2/token")
						.with(httpBasic(client.client().clientId(), client.rawClientSecret()))
						.contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.param("grant_type", "client_credentials")
						.param("scope", AdminApiScopes.READ + " " + AdminApiScopes.WRITE))
				.andExpect(status().isOk())
				.andReturn();
		JsonNode node = JSON_MAPPER.readTree(result.getResponse().getContentAsString());
		return node.get("access_token").asString();
	}

	private static void assertStrictCspMarkup(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).as("No inline <script> tags").isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).as("No inline on* handlers").isFalse();
		assertThat(INLINE_STYLE_PATTERN.matcher(html).find()).as("No inline style attributes").isFalse();
	}

}
