package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminService;
import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.scim.application.ScimTokenCreated;
import com.yigitucun.warden.scim.application.ScimTokenService;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimToken;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.flash;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class ScimAdminUiIntegrationTest extends AbstractIntegrationTest {

	private static final String PASSWORD = "Strong-Scim-Ui-Password-123!";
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
	private OrganizationService organizationService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private DelegatedRealmAdminService delegatedRealmAdminService;

	@Autowired
	private ScimTokenService scimTokenService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private Organization acmeOrg;
	private Organization globexOrg;
	private User superAdmin;
	private User delegatedAdminUser;
	private User delegatedViewerUser;
	private User regularMasterUser;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");
		this.acmeOrg = this.organizationService.create(this.acmeRealm.id(), "northwind", "Northwind Labs");
		this.globexOrg = this.organizationService.create(this.globexRealm.id(), "initech", "Initech LLC");

		Role adminRole = this.roleService.findByName(this.masterRealm.id(), Role.ADMIN_ROLE_NAME)
				.orElseGet(() -> this.roleService.create(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "Global Admin"));

		this.superAdmin = createUser(this.masterRealm.id(), "scim-super-admin", "scim-super@warden.test");
		this.roleService.assignRoleToUser(this.masterRealm.id(), this.superAdmin.id(), adminRole.id());

		this.delegatedAdminUser = createUser(this.masterRealm.id(), "scim-realm-admin", "scim-admin@warden.test");
		this.delegatedViewerUser = createUser(this.masterRealm.id(), "scim-realm-viewer", "scim-viewer@warden.test");
		this.regularMasterUser = createUser(this.masterRealm.id(), "scim-regular", "scim-regular@warden.test");
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM scim_tokens").update();
		this.jdbcClient.sql("DELETE FROM delegated_realm_admins").update();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.jdbcClient.sql("DELETE FROM audit_logs WHERE realm_id = :realmId")
						.param("realmId", realm.id()).update();
				this.realmService.delete(realm.id());
			}
		}
		List<UUID> masterUserIds = List.of(
				this.superAdmin.id(),
				this.delegatedAdminUser.id(),
				this.delegatedViewerUser.id(),
				this.regularMasterUser.id()
		);
		this.jdbcClient.sql("DELETE FROM audit_logs WHERE actor_user_id IN (:ids)")
				.param("ids", masterUserIds).update();
		this.jdbcClient.sql("DELETE FROM user_sessions WHERE user_id IN (:ids)")
				.param("ids", masterUserIds).update();
		for (UUID userId : masterUserIds) {
			this.jdbcClient.sql("DELETE FROM user_roles WHERE user_id = :id").param("id", userId).update();
			this.jdbcClient.sql("DELETE FROM credentials WHERE user_id = :id").param("id", userId).update();
			this.jdbcClient.sql("DELETE FROM users WHERE id = :id").param("id", userId).update();
		}
	}

	@Test
	void rendersScimPageWithBaseUrlExpandedDirectoryGroupAndStrictCsp() throws Exception {
		Cookie superCookie = login("scim-super-admin");

		MvcResult result = this.mockMvc.perform(get("/admin/realms/acme/scim").cookie(superCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("SCIM 2.0 Provisioning")))
				.andExpect(content().string(containsString("http://localhost:8080/realms/acme/scim/v2")))
				.andExpect(content().string(containsString("Deprovisioning Kill-Switch")))
				.andExpect(content().string(containsString("No SCIM tokens yet")))
				.andReturn();

		String html = result.getResponse().getContentAsString();
		assertStrictCspMarkup(html);

		String sidebar = html.substring(html.indexOf("<aside id=\"sidebar\""), html.indexOf("</aside>"));
		assertThat(sidebar)
				.contains("data-sidebar-group=\"directory\"")
				.containsPattern("id=\"admin-nav-directory\"[^>]*aria-expanded=\"true\"")
				.containsPattern("<ul id=\"admin-nav-list-directory\"\\s*>")
				.containsPattern("href=\"/admin/realms/acme/scim\"\\s+aria-current=\"page\"")
				.containsPattern("id=\"admin-nav-applications\"[^>]*aria-expanded=\"false\"")
				.containsPattern("id=\"admin-nav-security\"[^>]*aria-expanded=\"false\"")
				.containsPattern("id=\"admin-nav-monitoring\"[^>]*aria-expanded=\"false\"")
				.containsPattern("id=\"admin-nav-configuration\"[^>]*aria-expanded=\"false\"");
	}

	@Test
	void createTokenRendersOneTimeRevealBannerAndRevokeUpdatesStatusAndBlocksScimAuth() throws Exception {
		Cookie superCookie = login("scim-super-admin");

		// Create token via PRG -> flash attribute carries one-time raw token
		MvcResult createPost = this.mockMvc.perform(post("/admin/realms/acme/scim/tokens")
						.cookie(superCookie)
						.with(csrf())
						.param("name", "Okta Directory Sync")
						.param("organizationId", "")
						.param("expirationPreset", "90d"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/scim"))
				.andExpect(flash().attributeExists("createdScimToken", "createdScimTokenName", "scimStatusMessage"))
				.andReturn();

		String rawToken = (String) createPost.getFlashMap().get("createdScimToken");
		assertThat(rawToken).startsWith(ScimConstants.TOKEN_PREFIX);

		// Follow PRG redirect with flash map -> renders one-time reveal banner
		MvcResult afterCreate = this.mockMvc.perform(get("/admin/realms/acme/scim")
						.cookie(superCookie)
						.flashAttrs(createPost.getFlashMap()))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"one-time-scim-token\"")))
				.andExpect(content().string(containsString(rawToken)))
				.andExpect(content().string(containsString("Okta Directory Sync")))
				.andExpect(content().string(containsString("Realm-wide")))
				.andExpect(content().string(containsString("Active")))
				.andReturn();
		assertStrictCspMarkup(afterCreate.getResponse().getContentAsString());

		// Subsequent refresh must NOT display the raw token again
		this.mockMvc.perform(get("/admin/realms/acme/scim").cookie(superCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("id=\"one-time-scim-token\""))))
				.andExpect(content().string(not(containsString(rawToken))))
				.andExpect(content().string(containsString("Okta Directory Sync")));

		// Raw token authenticates cleanly against SCIM API
		this.mockMvc.perform(get("/realms/acme/scim/v2/Users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rawToken))
				.andExpect(status().isOk());

		// Revoke token via UI endpoint
		List<ScimToken> tokens = this.scimTokenService.listByRealm(this.acmeRealm.id());
		assertThat(tokens).hasSize(1);
		UUID tokenId = tokens.getFirst().id();

		MvcResult revokePost = this.mockMvc.perform(post("/admin/realms/acme/scim/tokens/" + tokenId + "/revoke")
						.cookie(superCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/scim"))
				.andExpect(flash().attributeExists("scimStatusMessage"))
				.andReturn();

		this.mockMvc.perform(get("/admin/realms/acme/scim")
						.cookie(superCookie)
						.flashAttrs(revokePost.getFlashMap()))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Revoked")))
				.andExpect(content().string(not(containsString("/tokens/" + tokenId + "/revoke"))))
				.andExpect(content().string(containsString("/tokens/" + tokenId + "/delete")));

		// Revoked token is immediately rejected with 401 on SCIM API
		this.mockMvc.perform(get("/realms/acme/scim/v2/Users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + rawToken))
				.andExpect(status().isUnauthorized());

		// Custom date expiration works for future dates and rejects past dates
		String futureDate = LocalDate.now(ZoneOffset.UTC).plusDays(14).toString();
		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens")
						.cookie(superCookie)
						.with(csrf())
						.param("name", "Custom Expiry Token")
						.param("expirationPreset", "custom")
						.param("customExpiresAt", futureDate))
				.andExpect(status().is3xxRedirection())
				.andExpect(flash().attributeExists("createdScimToken"));

		String pastDate = LocalDate.now(ZoneOffset.UTC).minusDays(2).toString();
		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens")
						.cookie(superCookie)
						.with(csrf())
						.param("name", "Past Expiry Token")
						.param("expirationPreset", "custom")
						.param("customExpiresAt", pastDate))
				.andExpect(status().is3xxRedirection())
				.andExpect(flash().attributeExists("scimErrorMessage"))
				.andExpect(flash().attributeCount(1));
	}

	@Test
	void organizationDetailShortcutLinksToFilteredScimPageAndCrossRealmRevokeIsRejected() throws Exception {
		Cookie superCookie = login("scim-super-admin");

		this.scimTokenService.createToken(this.acmeRealm.id(), null, "Realm Global Sync", null, "test");
		this.scimTokenService.createToken(this.acmeRealm.id(), this.acmeOrg.id(), "Northwind SCIM", null, "test");
		ScimTokenCreated globexToken = this.scimTokenService.createToken(
				this.globexRealm.id(), this.globexOrg.id(), "Globex SCIM", null, "test");

		// Organization detail shows contextual SCIM shortcut with active count badge
		MvcResult orgDetail = this.mockMvc.perform(
						get("/admin/realms/acme/organizations/" + this.acmeOrg.publicId()).cookie(superCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString(
						"href=\"/admin/realms/acme/scim?organizationId=" + this.acmeOrg.id() + "\"")))
				.andExpect(content().string(containsString("SCIM Tokens")))
				.andReturn();
		assertStrictCspMarkup(orgDetail.getResponse().getContentAsString());

		// Filtered SCIM page shows only Northwind token, hides realm-wide token
		this.mockMvc.perform(get("/admin/realms/acme/scim")
						.param("organizationId", this.acmeOrg.id().toString())
						.cookie(superCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Northwind SCIM")))
				.andExpect(content().string(not(containsString("Realm Global Sync"))));

		// Cross-realm org filter -> 404
		this.mockMvc.perform(get("/admin/realms/acme/scim")
						.param("organizationId", this.globexOrg.id().toString())
						.cookie(superCookie))
				.andExpect(status().isNotFound());

		// Cross-realm revoke -> 404 and Globex token stays active
		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens/" + globexToken.token().id() + "/revoke")
						.cookie(superCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());

		this.mockMvc.perform(get("/realms/globex/scim/v2/Users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + globexToken.rawToken()))
				.andExpect(status().isOk());
	}

	@Test
	void permanentDeleteInAdminUiEnforcesTwoStepGuardAuditsAndIsolatesCrossRealmTokens() throws Exception {
		Cookie superCookie = login("scim-super-admin");

		ScimTokenCreated activeToken = this.scimTokenService.createToken(
				this.acmeRealm.id(), null, "Okta Active Guard", null, "test");
		UUID activeTokenId = activeToken.token().id();

		// Active row shows Revoke button and NOT Delete button
		MvcResult activePage = this.mockMvc.perform(get("/admin/realms/acme/scim").cookie(superCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/tokens/" + activeTokenId + "/revoke")))
				.andExpect(content().string(not(containsString("/tokens/" + activeTokenId + "/delete"))))
				.andReturn();
		assertStrictCspMarkup(activePage.getResponse().getContentAsString());

		// Direct POST /delete on an ACTIVE token is rejected with an error flash and token stays active
		MvcResult activeDeleteAttempt = this.mockMvc.perform(
						post("/admin/realms/acme/scim/tokens/" + activeTokenId + "/delete")
								.cookie(superCookie)
								.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/scim"))
				.andExpect(flash().attributeExists("scimErrorMessage"))
				.andExpect(flash().attributeCount(1))
				.andReturn();

		MvcResult afterRejectedDelete = this.mockMvc.perform(get("/admin/realms/acme/scim")
						.cookie(superCookie)
						.flashAttrs(activeDeleteAttempt.getFlashMap()))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString(
						"Active SCIM tokens must be revoked before they can be permanently deleted.")))
				.andExpect(content().string(containsString("Okta Active Guard")))
				.andReturn();
		assertStrictCspMarkup(afterRejectedDelete.getResponse().getContentAsString());

		assertThat(this.scimTokenService.findById(this.acmeRealm.id(), activeTokenId)).isPresent();
		this.mockMvc.perform(get("/realms/acme/scim/v2/Users")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + activeToken.rawToken()))
				.andExpect(status().isOk());

		// Step 1: Revoke -> Delete button replaces Revoke button
		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens/" + activeTokenId + "/revoke")
						.cookie(superCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());

		MvcResult revokedPage = this.mockMvc.perform(get("/admin/realms/acme/scim").cookie(superCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Revoked")))
				.andExpect(content().string(not(containsString("/tokens/" + activeTokenId + "/revoke"))))
				.andExpect(content().string(containsString("/tokens/" + activeTokenId + "/delete")))
				.andExpect(content().string(containsString("data-confirm-submit=\"true\"")))
				.andReturn();
		assertStrictCspMarkup(revokedPage.getResponse().getContentAsString());

		// Step 2: Permanently delete the REVOKED token -> redirect + success flash, row removed, audit logged
		MvcResult deletePost = this.mockMvc.perform(
						post("/admin/realms/acme/scim/tokens/" + activeTokenId + "/delete")
								.cookie(superCookie)
								.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/scim"))
				.andExpect(flash().attributeExists("scimStatusMessage"))
				.andReturn();

		MvcResult afterDelete = this.mockMvc.perform(get("/admin/realms/acme/scim")
						.cookie(superCookie)
						.flashAttrs(deletePost.getFlashMap()))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("permanently deleted")))
				.andExpect(content().string(not(containsString("/tokens/" + activeTokenId + "/delete"))))
				.andExpect(content().string(containsString("No SCIM tokens yet")))
				.andReturn();
		assertStrictCspMarkup(afterDelete.getResponse().getContentAsString());

		Integer remainingRows = this.jdbcClient.sql("SELECT COUNT(*) FROM scim_tokens WHERE id = :id")
				.param("id", activeTokenId)
				.query(Integer.class)
				.single();
		assertThat(remainingRows).isZero();

		Map<String, Object> auditRow = this.jdbcClient.sql("""
				SELECT actor_user_id, actor_username, target_type, target_id, details
				FROM audit_logs
				WHERE realm_id = :realmId
				  AND action = :action
				  AND target_id = :targetId
				""")
				.param("realmId", this.acmeRealm.id())
				.param("action", AuditAction.SCIM_TOKEN_DELETED.name())
				.param("targetId", activeTokenId.toString())
				.query()
				.singleRow();
		assertThat(auditRow.get("actor_user_id")).isEqualTo(this.superAdmin.id());
		assertThat(auditRow.get("actor_username")).isEqualTo("scim-super-admin");
		assertThat(auditRow.get("target_type")).isEqualTo("SCIM_TOKEN");
		assertThat((String) auditRow.get("details"))
				.contains("tokenId=" + activeTokenId)
				.contains("name=Okta Active Guard")
				.contains("tokenPrefix=" + activeToken.token().tokenPrefix())
				.doesNotContain(activeToken.rawToken())
				.doesNotContain(activeToken.token().tokenHash());

		// Expired org-scoped token also shows Delete button and preserves organization filter on PRG redirect
		ScimTokenCreated expiredOrgToken = this.scimTokenService.createToken(
				this.acmeRealm.id(),
				this.acmeOrg.id(),
				"Expired Org Sync",
				Instant.now().plus(1, ChronoUnit.DAYS),
				"test"
		);
		UUID expiredTokenId = expiredOrgToken.token().id();
		this.jdbcClient.sql("UPDATE scim_tokens SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = :id")
				.param("id", expiredTokenId)
				.update();

		MvcResult expiredPage = this.mockMvc.perform(get("/admin/realms/acme/scim")
						.param("organizationId", this.acmeOrg.id().toString())
						.cookie(superCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Expired")))
				.andExpect(content().string(containsString("/tokens/" + expiredTokenId + "/delete")))
				.andReturn();
		assertStrictCspMarkup(expiredPage.getResponse().getContentAsString());

		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens/" + expiredTokenId + "/delete")
						.cookie(superCookie)
						.with(csrf())
						.param("filterOrganizationId", this.acmeOrg.id().toString()))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/admin/realms/acme/scim?organizationId=" + this.acmeOrg.id()))
				.andExpect(flash().attributeExists("scimStatusMessage"));

		assertThat(this.scimTokenService.findById(this.acmeRealm.id(), expiredTokenId)).isEmpty();

		// Cross-realm delete returns 404 and leaves Globex revoked token untouched
		ScimTokenCreated globexToken = this.scimTokenService.createToken(
				this.globexRealm.id(), null, "Globex Revoked", null, "test");
		this.scimTokenService.revokeToken(this.globexRealm.id(), globexToken.token().id(), "test");

		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens/" + globexToken.token().id() + "/delete")
						.cookie(superCookie)
						.with(csrf()))
				.andExpect(status().isNotFound());
		assertThat(this.scimTokenService.findById(this.globexRealm.id(), globexToken.token().id())).isPresent();
	}

	@Test
	void enforcesDelegatedAdminPermissionsAndSidebarVisibilityGuard() throws Exception {
		this.delegatedRealmAdminService.grant(
				this.acmeRealm.id(), this.delegatedAdminUser.id(),
				DelegatedAdminAccessLevel.REALM_ADMIN, this.superAdmin.id());
		this.delegatedRealmAdminService.grant(
				this.acmeRealm.id(), this.delegatedViewerUser.id(),
				DelegatedAdminAccessLevel.REALM_VIEWER, this.superAdmin.id());

		// 1. Delegated REALM_ADMIN on assigned realm: sees sidebar link & can view/create/revoke
		Cookie realmAdminCookie = login("scim-realm-admin");
		MvcResult adminPage = this.mockMvc.perform(get("/admin/realms/acme/scim").cookie(realmAdminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("SCIM 2.0 Provisioning")))
				.andReturn();
		String adminHtml = adminPage.getResponse().getContentAsString();
		String adminSidebar = adminHtml.substring(adminHtml.indexOf("<aside id=\"sidebar\""), adminHtml.indexOf("</aside>"));
		assertThat(adminSidebar).contains("href=\"/admin/realms/acme/scim\"");

		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens")
						.cookie(realmAdminCookie)
						.with(csrf())
						.param("name", "Delegated Admin Token")
						.param("expirationPreset", "30d"))
				.andExpect(status().is3xxRedirection())
				.andExpect(flash().attributeExists("createdScimToken"));

		// REALM_ADMIN can revoke and permanently delete tokens in their assigned realm
		UUID delegatedTokenId = this.scimTokenService.listByRealm(this.acmeRealm.id()).getFirst().id();
		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens/" + delegatedTokenId + "/revoke")
						.cookie(realmAdminCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection());
		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens/" + delegatedTokenId + "/delete")
						.cookie(realmAdminCookie)
						.with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andExpect(flash().attributeExists("scimStatusMessage"));
		assertThat(this.scimTokenService.findById(this.acmeRealm.id(), delegatedTokenId)).isEmpty();

		// REALM_ADMIN is denied on unassigned realms and master
		this.mockMvc.perform(get("/admin/realms/globex/scim").cookie(realmAdminCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(get("/admin/realms/master/scim").cookie(realmAdminCookie))
				.andExpect(status().isForbidden());

		// 2. Delegated REALM_VIEWER (unauthorized for SCIM token management):
		//    denied on /scim endpoints (including /delete) AND does NOT see SCIM link in sidebar or org detail
		ScimTokenCreated viewerTarget = this.scimTokenService.createToken(
				this.acmeRealm.id(), null, "Viewer Protected Token", null, "test");
		this.scimTokenService.revokeToken(this.acmeRealm.id(), viewerTarget.token().id(), "test");

		Cookie viewerCookie = login("scim-realm-viewer");
		this.mockMvc.perform(get("/admin/realms/acme/scim").cookie(viewerCookie))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens")
						.cookie(viewerCookie)
						.with(csrf())
						.param("name", "Viewer Should Fail"))
				.andExpect(status().isForbidden());
		this.mockMvc.perform(post("/admin/realms/acme/scim/tokens/" + viewerTarget.token().id() + "/delete")
						.cookie(viewerCookie)
						.with(csrf()))
				.andExpect(status().isForbidden());
		assertThat(this.scimTokenService.findById(this.acmeRealm.id(), viewerTarget.token().id())).isPresent();

		MvcResult viewerUsersPage = this.mockMvc.perform(get("/admin/realms/acme/users").cookie(viewerCookie))
				.andExpect(status().isOk())
				.andReturn();
		String viewerHtml = viewerUsersPage.getResponse().getContentAsString();
		String viewerSidebar = viewerHtml.substring(viewerHtml.indexOf("<aside id=\"sidebar\""), viewerHtml.indexOf("</aside>"));
		assertThat(viewerSidebar)
				.doesNotContain("/admin/realms/acme/scim")
				.doesNotContain("SCIM Provisioning");

		this.mockMvc.perform(get("/admin/realms/acme/organizations/" + this.acmeOrg.publicId()).cookie(viewerCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/admin/realms/acme/scim"))));

		// 3. Regular non-admin master user is denied
		Cookie regularCookie = login("scim-regular");
		this.mockMvc.perform(get("/admin/realms/acme/scim").cookie(regularCookie))
				.andExpect(status().isForbidden());
	}

	private User createUser(UUID realmId, String username, String email) {
		User user = this.userService.create(realmId, username, email, username, "User");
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

	private static void assertStrictCspMarkup(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).as("No inline <script> tags").isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).as("No inline on* handlers").isFalse();
		assertThat(INLINE_STYLE_PATTERN.matcher(html).find()).as("No inline style attributes").isFalse();
	}

}
