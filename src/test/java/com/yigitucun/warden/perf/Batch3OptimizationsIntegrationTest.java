package com.yigitucun.warden.perf;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogPage;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.forwardauth.application.ForwardAuthIdentityService;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.application.GroupSummaryPage;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.webhook.application.RealmWebhookCache;
import com.yigitucun.warden.webhook.application.WebhookService;
import com.yigitucun.warden.webhook.domain.RealmWebhook;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class Batch3OptimizationsIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";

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
	private AuditLogService auditLogService;

	@Autowired
	private WebhookService webhookService;

	@Autowired
	private RealmWebhookCache realmWebhookCache;

	@Autowired
	private RealmForwardAuthService forwardAuthService;

	@Autowired
	private ForwardAuthIdentityService forwardAuthIdentityService;

	@Autowired
	private PlatformTransactionManager transactionManager;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;

	@BeforeEach
	void setUp() {
		this.masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = this.roleService.getOrCreate(this.masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = this.userService.findByUsername(this.masterRealm.id(), "admin")
				.orElseGet(() -> this.userService.create(this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.userService.unlock(this.masterRealm.id(), admin.id());
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), VALID_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");
		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), VALID_PASSWORD);
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM webhook_deliveries").update();
		this.jdbcClient.sql("DELETE FROM realm_webhooks").update();
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		this.jdbcClient.sql("DELETE FROM groups").update();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.roleService.findAllByRealm(realm.id())
						.forEach(role -> this.roleService.delete(realm.id(), role.id()));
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
		this.jdbcClient.sql("DELETE FROM roles").update();
	}

	@Test
	void groupMembersHtmxCandidateSearchRespectsLimitExcludesExistingMembersAndSupportsPagination() throws Exception {
		Cookie adminCookie = login("master", "admin");
		Group eng = this.groupService.create(this.acmeRealm.id(), "engineering", "Engineering");
		Group ops = this.groupService.create(this.acmeRealm.id(), "operations", "Operations");
		Group sec = this.groupService.create(this.acmeRealm.id(), "security", "Security");

		// Create a cross-realm user that must never appear in acme candidate search
		this.userService.create(this.globexRealm.id(), "cand-globex-user", "cand-globex@globex.test", "Globex", "User");

		// Create 25 candidate users in acme
		for (int i = 1; i <= 25; i++) {
			String suffix = String.format("%02d", i);
			User u = this.userService.create(
					this.acmeRealm.id(), "cand-user-" + suffix, "cand-" + suffix + "@acme.test", "Cand", suffix);
			if (i <= 3) {
				this.groupService.addMember(this.acmeRealm.id(), eng.id(), u.id());
			}
		}

		// Group detail page must NOT render a <select name="userId"> with all realm users
		mockMvc.perform(get("/admin/realms/acme/groups/" + eng.id()).cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("<select name=\"userId\""))))
				.andExpect(content().string(containsString("members/candidates")))
				.andExpect(content().string(containsString("cand-user-01")));

		// HTMX candidate search returns at most 20 non-members, excludes existing members and other realms
		String candidatesHtml = mockMvc.perform(get("/admin/realms/acme/groups/" + eng.id() + "/members/candidates")
						.cookie(adminCookie)
						.header("HX-Request", "true")
						.param("q", "cand-"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("cand-user-01"))))
				.andExpect(content().string(not(containsString("cand-user-02"))))
				.andExpect(content().string(not(containsString("cand-user-03"))))
				.andExpect(content().string(not(containsString("cand-globex-user"))))
				.andExpect(content().string(containsString("cand-user-04")))
				.andExpect(content().string(containsString("cand-user-23")))
				.andExpect(content().string(not(containsString("cand-user-24"))))
				.andReturn()
				.getResponse()
				.getContentAsString();
		assertThat(candidatesHtml).contains("Showing first 20 matching users");

		// HTMX member list pagination & search
		mockMvc.perform(get("/admin/realms/acme/groups/" + eng.id() + "/members")
						.cookie(adminCookie)
						.header("HX-Request", "true")
						.param("page", "0")
						.param("size", "2"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("cand-user-01")))
				.andExpect(content().string(containsString("cand-user-02")))
				.andExpect(content().string(not(containsString("cand-user-03"))));

		mockMvc.perform(get("/admin/realms/acme/groups/" + eng.id() + "/members")
						.cookie(adminCookie)
						.header("HX-Request", "true")
						.param("page", "1")
						.param("size", "2"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("cand-user-03")))
				.andExpect(content().string(not(containsString("cand-user-01"))));

		mockMvc.perform(get("/admin/realms/acme/groups/" + eng.id() + "/members")
						.cookie(adminCookie)
						.header("HX-Request", "true")
						.param("q", "cand-02@acme.test"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("cand-user-02")))
				.andExpect(content().string(not(containsString("cand-user-01"))));

		// Groups list pagination
		GroupSummaryPage page0 = this.groupService.findSummariesPage(this.acmeRealm.id(), null, 0, 2);
		assertThat(page0.totalItems()).isEqualTo(3);
		assertThat(page0.totalPages()).isEqualTo(2);
		assertThat(page0.items()).extracting(s -> s.name()).containsExactly(eng.name(), ops.name());
		assertThat(page0.items().getFirst().memberCount()).isEqualTo(3);

		GroupSummaryPage page1 = this.groupService.findSummariesPage(this.acmeRealm.id(), null, 1, 2);
		assertThat(page1.items()).extracting(s -> s.name()).containsExactly(sec.name());

		mockMvc.perform(get("/admin/realms/acme/groups")
						.cookie(adminCookie)
						.param("page", "0")
						.param("size", "2"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("engineering")))
				.andExpect(content().string(containsString("operations")))
				.andExpect(content().string(not(containsString(">security<"))));
	}

	@Test
	void includePasskeysFlagLoadsPasskeysScriptOnlyOnPasskeyUiPagesAndUsesVersionedAssets() throws Exception {
		Cookie adminCookie = login("master", "admin");
		Cookie aliceCookie = login("acme", "alice");

		// Admin overview & users list do NOT load passkeys.js, and use ?v= versioned assets
		mockMvc.perform(get("/admin").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/css/main.css?v=")))
				.andExpect(content().string(not(containsString("/js/passkeys.js"))));

		mockMvc.perform(get("/admin/realms/acme/users").cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/js/passkeys.js"))));

		// Admin user detail DOES load versioned passkeys.js
		mockMvc.perform(get("/admin/realms/acme/users/" + this.alice.id()).cookie(adminCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/js/passkeys.js?v=")));

		// Account profile does NOT load passkeys.js; Account security DOES load versioned passkeys.js
		mockMvc.perform(get("/realms/acme/account").cookie(aliceCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/css/main.css?v=")))
				.andExpect(content().string(not(containsString("/js/passkeys.js"))));

		mockMvc.perform(get("/realms/acme/account/security").cookie(aliceCookie))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/js/passkeys.js?v=")));
	}

	@Test
	void auditLogUnionQueryDeduplicatesAndPaginatesByActorIdTargetIdAndActorUsername() {
		UUID aliceId = this.alice.id();
		// Event 1: actor_user_id = aliceId AND actor_username = "alice" (matches 2 UNION branches -> must deduplicate!)
		AuditLog e1 = this.auditLogService.record(
				this.acmeRealm.id(), aliceId, "alice", AuditAction.LOGIN_SUCCESS, "USER", aliceId.toString(),
				"127.0.0.1", "ua", "self-login");
		// Event 2: target_id = aliceId only (performed by admin)
		AuditLog e2 = this.auditLogService.record(
				this.acmeRealm.id(), null, "admin", AuditAction.USER_UPDATED, "USER", aliceId.toString(),
				"127.0.0.1", "ua", "admin-update");
		// Event 3: actor_username = "alice" only (actor_user_id null, e.g. failed login)
		AuditLog e3 = this.auditLogService.record(
				this.acmeRealm.id(), null, "alice", AuditAction.LOGIN_FAILURE, "USER", "other-target",
				"127.0.0.1", "ua", "bad-pass");
		// Unrelated event in same realm
		this.auditLogService.record(
				this.acmeRealm.id(), null, "bob", AuditAction.LOGIN_SUCCESS, "USER", UUID.randomUUID().toString(),
				"127.0.0.1", "ua", "bob-login");

		AuditLogPage page0 = this.auditLogService.findPageByRealmAndUser(this.acmeRealm.id(), aliceId, "alice", 0, 2);
		assertThat(page0.totalItems()).isEqualTo(3);
		assertThat(page0.totalPages()).isEqualTo(2);
		assertThat(page0.items()).extracting(AuditLog::id).containsExactly(e3.id(), e2.id());

		AuditLogPage page1 = this.auditLogService.findPageByRealmAndUser(this.acmeRealm.id(), aliceId, "alice", 1, 2);
		assertThat(page1.items()).extracting(AuditLog::id).containsExactly(e1.id());
	}

	@Test
	void realmWebhookCacheEvictsAfterCommitAndPreservesCacheOnRollback() {
		// Prime cache with empty list for acme
		assertThat(this.realmWebhookCache.findEnabledByRealm(this.acmeRealm.id())).isEmpty();

		// Rolled-back insert must NOT leave stale/uncommitted webhook in cache
		TransactionTemplate tx = new TransactionTemplate(this.transactionManager);
		tx.executeWithoutResult(status -> {
			this.webhookService.create(
					this.acmeRealm.id(), "Rolled Back", "https://example.com/hook", true, List.of("USER_CREATED"));
			status.setRollbackOnly();
		});
		assertThat(this.realmWebhookCache.findEnabledByRealm(this.acmeRealm.id())).isEmpty();

		// Committed create evicts cache afterCommit -> next read sees the new webhook
		RealmWebhook created = this.webhookService.create(
				this.acmeRealm.id(), "Committed Hook", "https://example.com/hook", true, List.of("USER_CREATED")).webhook();
		List<RealmWebhook> enabled = this.realmWebhookCache.findEnabledByRealm(this.acmeRealm.id());
		assertThat(enabled).extracting(RealmWebhook::id).containsExactly(created.id());

		// Committed delete evicts cache afterCommit -> next read sees empty list again
		this.webhookService.delete(this.acmeRealm.id(), created.id());
		assertThat(this.realmWebhookCache.findEnabledByRealm(this.acmeRealm.id())).isEmpty();
	}

	@Test
	void forwardAuthIdentityCacheInvalidatesAfterCommitOnRoleGroupAndEnabledChanges() throws Exception {
		this.forwardAuthService.save(this.acmeRealm.id(), true, List.of("app.acme.test"));
		Cookie aliceCookie = login("acme", "alice");

		// Initial forward-auth request warms cache
		mockMvc.perform(get("/realms/acme/outpost/auth")
						.cookie(aliceCookie)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "app.acme.test")
						.header("X-Forwarded-Uri", "/dashboard"))
				.andExpect(status().isOk())
				.andExpect(header().string("X-Warden-User", "alice"))
				.andExpect(header().string("X-Warden-Roles", ""));

		// Assigning a role invalidates Forward-Auth user cache after commit
		Role opsRole = this.roleService.create(this.acmeRealm.id(), "ops", "Ops");
		this.roleService.assignRoleToUser(this.acmeRealm.id(), this.alice.id(), opsRole.id());

		mockMvc.perform(get("/realms/acme/outpost/auth")
						.cookie(aliceCookie)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "app.acme.test")
						.header("X-Forwarded-Uri", "/dashboard"))
				.andExpect(status().isOk())
				.andExpect(header().string("X-Warden-Roles", "ops"));

		// Disabling the user immediately invalidates Forward-Auth cache
		this.userService.setEnabled(this.acmeRealm.id(), this.alice.id(), false);

		mockMvc.perform(get("/realms/acme/outpost/auth")
						.cookie(aliceCookie)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "app.acme.test")
						.header("X-Forwarded-Uri", "/dashboard"))
				.andExpect(status().isUnauthorized());

		assertThat(this.forwardAuthIdentityService.resolveActiveUser(this.acmeRealm.id(), this.alice.id())).isEmpty();
	}

	private Cookie login(String realmName, String username) throws Exception {
		MvcResult loginResult = mockMvc.perform(post("/realms/" + realmName + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = loginResult.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

}
