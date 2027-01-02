package com.yigitucun.warden.forwardauth;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Pattern;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.forwardauth.web.ForwardAuthController;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenPublicUrl;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponentsBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.head;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class ForwardAuthIntegrationTest extends AbstractIntegrationTest {

	private static final String USER_PASSWORD = "correct-horse-battery-staple";
	private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile("<script(?![^>]*\\bsrc=)[^>]*>", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_STYLE_TAG_PATTERN = Pattern.compile("<style\\b", Pattern.CASE_INSENSITIVE);
	private static final Pattern INLINE_EVENT_HANDLER_PATTERN = Pattern.compile("\\son[a-z]+\\s*=", Pattern.CASE_INSENSITIVE);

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
	private RealmForwardAuthService forwardAuthService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private WardenPublicUrl publicUrl;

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
				.orElseGet(() -> this.userService.create(
						this.masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		this.credentialService.setPassword(this.masterRealm.id(), admin.id(), USER_PASSWORD);
		this.roleService.assignRoleToUser(this.masterRealm.id(), admin.id(), adminRole.id());

		this.acmeRealm = this.realmService.create("acme", "Acme Corp");
		this.globexRealm = this.realmService.create("globex", "Globex Inc");

		this.alice = this.userService.create(this.acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		this.credentialService.setPassword(this.acmeRealm.id(), this.alice.id(), USER_PASSWORD);

		Role directRole = this.roleService.create(this.acmeRealm.id(), "viewer", "Direct viewer role");
		Role inheritedRole = this.roleService.create(this.acmeRealm.id(), "ops-admin", "Group inherited role");
		this.roleService.assignRoleToUser(this.acmeRealm.id(), this.alice.id(), directRole.id());

		Group opsGroup = this.groupService.create(this.acmeRealm.id(), "homelab-ops", "Homelab operations");
		this.groupService.addRole(this.acmeRealm.id(), opsGroup.id(), inheritedRole.id());
		this.groupService.addMember(this.acmeRealm.id(), opsGroup.id(), this.alice.id());

		this.forwardAuthService.save(
				this.acmeRealm.id(),
				true,
				List.of("grafana.acme.test", "*.apps.acme.test")
		);
		this.forwardAuthService.save(
				this.globexRealm.id(),
				true,
				List.of("portal.globex.test")
		);

		this.jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM user_sessions").update();
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
		for (Realm realm : this.realmService.findAll()) {
			if (!realm.isMaster()) {
				this.groupService.findAllByRealm(realm.id())
						.forEach(group -> this.groupService.delete(realm.id(), group.id()));
				this.userService.findAllByRealm(realm.id()).forEach(user -> {
					this.credentialService.deleteAllForUser(realm.id(), user.id());
					this.userService.delete(realm.id(), user.id());
				});
				this.roleService.findAllByRealm(realm.id())
						.forEach(role -> this.roleService.delete(realm.id(), role.id()));
				this.realmService.delete(realm.id());
			}
		}
	}

	@Test
	void disabledRealmAndDisabledForwardAuthAreRejected() throws Exception {
		// Disabled Forward Auth -> 403
		this.forwardAuthService.save(this.acmeRealm.id(), false, List.of("grafana.acme.test"));
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/dashboards"))
				.andExpect(status().isForbidden())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

		// Disabled Realm -> 404 (from RealmContextFilter)
		this.realmService.setEnabled(this.globexRealm.id(), false);
		this.mockMvc.perform(get("/realms/globex/outpost/auth")
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "portal.globex.test")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isNotFound());
	}

	@Test
	void disallowedHostsAndOpenRedirectAttemptsAreRejectedWith400() throws Exception {
		// Untrusted host
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "evil.com")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isBadRequest())
				.andExpect(header().doesNotExist(HttpHeaders.LOCATION));

		// Wildcard boundary check: evil-apps.acme.test and bare apps.acme.test must not match *.apps.acme.test
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "apps.acme.test")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isBadRequest());

		// Protocol-relative URI //evil.com
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "//evil.com/phish"))
				.andExpect(status().isBadRequest());

		// Invalid scheme javascript:
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE)
						.header("X-Forwarded-Proto", "javascript")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isBadRequest());

		// CRLF in X-Forwarded-Uri
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/ok\r\nSet-Cookie: hacked=1"))
				.andExpect(status().isBadRequest());

		// Untrusted rd param on login form must not be echoed or followed on post-login redirect
		this.mockMvc.perform(get("/realms/acme/login")
						.queryParam("rd", "https://evil.com/steal"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("evil.com"))));

		MvcResult loginWithEvilRd = this.mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD)
						.param("rd", "https://evil.com/steal"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(loginWithEvilRd.getResponse().getHeader(HttpHeaders.LOCATION))
				.doesNotContain("evil.com");
	}

	@Test
	void unauthenticatedHtmlRedirectsToLoginAndReturnsAfterSignInWhileApiAndMode401Return401() throws Exception {
		// 1. Unauthenticated browser request -> 302 to /realms/acme/login?rd=... (X-Forwarded-Prefix ignored)
		MvcResult redirectResult = this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.header(HttpHeaders.ACCEPT, "text/html,application/xhtml+xml")
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "dash.apps.acme.test")
						.header("X-Forwarded-Prefix", "/spoofed-prefix")
						.header("X-Forwarded-Uri", "/panel?org=1"))
				.andExpect(status().isFound())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
				.andReturn();

		String location = redirectResult.getResponse().getHeader(HttpHeaders.LOCATION);
		assertThat(location).startsWith(this.publicUrl.baseUrl() + "/realms/acme/login?rd=");
		String encodedRd = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("rd");
		String decodedRd = URLDecoder.decode(encodedRd, StandardCharsets.UTF_8);
		assertThat(decodedRd).isEqualTo("https://dash.apps.acme.test/panel?org=1");
		assertThat(decodedRd).doesNotContain("spoofed-prefix");

		// 2. Login page renders hidden rd field
		this.mockMvc.perform(get("/realms/acme/login").queryParam("rd", decodedRd))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("name=\"rd\" value=\"https://dash.apps.acme.test/panel?org=1\"")));

		// 3. Submitting login with validated rd redirects seamlessly back to protected app
		MvcResult postLogin = this.mockMvc.perform(post("/realms/acme/login")
						.with(csrf())
						.param("username", "alice")
						.param("password", USER_PASSWORD)
						.param("rd", decodedRd))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		assertThat(postLogin.getResponse().getHeader(HttpHeaders.LOCATION))
				.isEqualTo("https://dash.apps.acme.test/panel?org=1");

		// 4. ?mode=401 returns 401 even when Accept is text/html
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.queryParam("mode", "401")
						.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

		// 5. Non-HTML / API request returns 401
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/api/v1/status"))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));
	}

	@Test
	void authenticatedUserReceivesWardenHeadersEnforcesRoleGroupChecksAndIsolatesRealms() throws Exception {
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);

		// 1. Authorized GET returns 200, no-store, and exact X-Warden-* headers including group-inherited role
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.cookie(aliceSession)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/dashboards"))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
				.andExpect(header().string(ForwardAuthController.HEADER_USER, "alice"))
				.andExpect(header().string(ForwardAuthController.HEADER_SUBJECT, this.alice.id().toString()))
				.andExpect(header().string(ForwardAuthController.HEADER_EMAIL, "alice@acme.test"))
				.andExpect(header().string(ForwardAuthController.HEADER_ROLES, "ops-admin,viewer"))
				.andExpect(header().string(ForwardAuthController.HEADER_GROUPS, "homelab-ops"))
				.andExpect(header().string(ForwardAuthController.HEADER_REALM, "acme"));

		// 2. HEAD also succeeds with identical headers
		this.mockMvc.perform(head("/realms/acme/outpost/auth")
						.cookie(aliceSession)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/dashboards"))
				.andExpect(status().isOk())
				.andExpect(header().string(ForwardAuthController.HEADER_USER, "alice"))
				.andExpect(header().string(ForwardAuthController.HEADER_ROLES, "ops-admin,viewer"));

		// 3. Required role (group-inherited) + group query params -> 200 when satisfied
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.cookie(aliceSession)
						.queryParam("role", "ops-admin,viewer")
						.queryParam("group", "homelab-ops")
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isOk());

		// 4. Missing required role -> 403
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.cookie(aliceSession)
						.queryParam("role", "super-admin")
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isForbidden())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

		// 5. Missing required group -> 403
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.cookie(aliceSession)
						.queryParam("group", "finance")
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isForbidden());

		// 6. Cross-realm session isolation: acme session treated as unauthenticated on globex outpost
		this.mockMvc.perform(get("/realms/globex/outpost/auth")
						.cookie(aliceSession)
						.header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "portal.globex.test")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isUnauthorized())
				.andExpect(header().doesNotExist(ForwardAuthController.HEADER_USER));

		this.mockMvc.perform(get("/realms/globex/outpost/auth")
						.cookie(aliceSession)
						.header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML_VALUE)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "portal.globex.test")
						.header("X-Forwarded-Uri", "/secret"))
				.andExpect(status().isFound())
				.andExpect(header().string(HttpHeaders.LOCATION, containsString("/realms/globex/login?rd=")));
	}

	@Test
	void adminConsoleSavesValidatesAuditsAndEvictsForwardAuthCache() throws Exception {
		Cookie adminSession = login(Realm.MASTER_NAME, "admin", USER_PASSWORD);

		// 1. Render Forward Auth settings page (no inline scripts/styles, includes snippets)
		MvcResult page = this.mockMvc.perform(get("/admin/realms/acme/forward-auth")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("/realms/acme/outpost/auth")))
				.andExpect(content().string(containsString("?mode=401")))
				.andExpect(content().string(containsString("error_page 401")))
				.andExpect(content().string(containsString("@warden_login")))
				.andExpect(content().string(containsString("X-Warden-Roles")))
				.andExpect(content().string(containsString("SERVER_SERVLET_SESSION_COOKIE_DOMAIN")))
				.andReturn();
		assertNoInlineScriptsOrStyles(page.getResponse().getContentAsString());

		// 2. Validation rejection (422) for bare wildcard '*'
		this.mockMvc.perform(post("/admin/realms/acme/forward-auth")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("allowedHosts", "*"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Invalid allowed host")));

		// 3. Validation rejection (422) for host with scheme/path
		this.mockMvc.perform(post("/admin/realms/acme/forward-auth")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "true")
						.param("allowedHosts", "https://grafana.acme.test/path"))
				.andExpect(status().isUnprocessableContent())
				.andExpect(content().string(containsString("Invalid allowed host")));

		// 4. Prime cache via outpost call, then disable via Admin Console -> cache evicted immediately -> 403
		Cookie aliceSession = login("acme", "alice", USER_PASSWORD);
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.cookie(aliceSession)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isOk());

		this.mockMvc.perform(post("/admin/realms/acme/forward-auth")
						.cookie(adminSession)
						.with(csrf())
						.header("HX-Request", "true")
						.param("enabled", "false")
						.param("allowedHosts", "grafana.acme.test"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("Forward Auth settings saved.")));

		List<AuditLog> logs = this.auditLogService.findPageByRealm(
				this.acmeRealm.id(), AuditAction.REALM_FORWARD_AUTH_UPDATED.name(), 0, 10).items();
		assertThat(logs).hasSize(1);
		assertThat(logs.getFirst().targetType()).isEqualTo("REALM_FORWARD_AUTH");
		assertThat(logs.getFirst().actorUsername()).isEqualTo("admin");

		// Cache must be evicted so outpost immediately rejects with 403
		this.mockMvc.perform(get("/realms/acme/outpost/auth")
						.cookie(aliceSession)
						.header("X-Forwarded-Proto", "https")
						.header("X-Forwarded-Host", "grafana.acme.test")
						.header("X-Forwarded-Uri", "/"))
				.andExpect(status().isForbidden());
	}

	private Cookie login(String realmSlug, String username, String password) throws Exception {
		MvcResult result = this.mockMvc.perform(post("/realms/" + realmSlug + "/login")
						.with(csrf())
						.param("username", username)
						.param("password", password))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		assertThat(sessionCookie).isNotNull();
		return sessionCookie;
	}

	private static void assertNoInlineScriptsOrStyles(String html) {
		assertThat(INLINE_SCRIPT_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_STYLE_TAG_PATTERN.matcher(html).find()).isFalse();
		assertThat(INLINE_EVENT_HANDLER_PATTERN.matcher(html).find()).isFalse();
	}

}
