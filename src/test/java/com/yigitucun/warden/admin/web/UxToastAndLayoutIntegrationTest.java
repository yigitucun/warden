package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.Map;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.web.WardenAssets;
import com.yigitucun.warden.web.WardenLocalizer;
import com.yigitucun.warden.web.WardenToast;
import com.yigitucun.warden.web.WardenToastHeaders;
import gg.jte.Content;
import gg.jte.TemplateEngine;
import gg.jte.output.StringOutput;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class UxToastAndLayoutIntegrationTest extends AbstractIntegrationTest {

	private static final String VALID_PASSWORD = "correct-horse-battery-staple";

	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private GroupService groupService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private RoleRepository roleRepository;

	@Autowired
	private TemplateEngine templateEngine;

	@Autowired
	private WardenLocalizer localizer;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Cookie adminSession;

	@BeforeEach
	void setUp() throws Exception {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		Role adminRole = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		User admin = userService.findByUsername(masterRealm.id(), "admin")
				.orElseGet(() -> userService.create(masterRealm.id(), "admin", "admin@master.test", "Master", "Admin"));
		credentialService.setPassword(masterRealm.id(), admin.id(), VALID_PASSWORD);
		roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());

		acmeRealm = realmService.create("acme", "Acme Corp");
		adminSession = loginAsAdmin();
	}

	@AfterEach
	void tearDown() {
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				groupService.findAllByRealm(realm.id())
						.forEach(group -> groupService.delete(realm.id(), group.id()));
				userService.findAllByRealm(realm.id()).forEach(user -> {
					credentialService.deleteAllForUser(realm.id(), user.id());
					userService.delete(realm.id(), user.id());
				});
				roleService.findAllByRealm(realm.id())
						.forEach(role -> roleService.delete(realm.id(), role.id()));
				realmService.delete(realm.id());
			}
		}
		userService.findAllByRealm(masterRealm.id()).forEach(user -> {
			credentialService.deleteAllForUser(masterRealm.id(), user.id());
			userService.delete(masterRealm.id(), user.id());
		});
		roleRepository.deleteAll();
	}

	@Test
	void adminAccountAndAuthLayoutsIncludeToasterProgressAndVersionedUiScripts() throws Exception {
		String basecoatScript = "<script src=\"" + WardenAssets.url("/js/basecoat.min.js") + "\" defer></script>";
		String toastScript = "<script src=\"" + WardenAssets.url("/js/toast.min.js") + "\" defer></script>";
		String uiScript = "<script src=\"" + WardenAssets.url("/js/warden-ui.js") + "\" defer></script>";

		// Admin layout
		mockMvc.perform(get("/admin").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"toaster\"")))
				.andExpect(content().string(containsString("id=\"warden-progress\"")))
				.andExpect(content().string(containsString(basecoatScript)))
				.andExpect(content().string(containsString(toastScript)))
				.andExpect(content().string(containsString(uiScript)))
				.andExpect(content().string(not(containsString("<script>"))));

		// Account layout
		mockMvc.perform(get("/realms/master/account").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"toaster\"")))
				.andExpect(content().string(containsString("id=\"warden-progress\"")))
				.andExpect(content().string(containsString(toastScript)))
				.andExpect(content().string(containsString(uiScript)));

		// Auth layout (login page)
		mockMvc.perform(get("/realms/acme/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"toaster\"")))
				.andExpect(content().string(containsString(basecoatScript)))
				.andExpect(content().string(containsString(toastScript)))
				.andExpect(content().string(containsString(uiScript)))
				.andExpect(content().string(not(containsString("<script>"))));
	}

	@Test
	void prgFlashStatusMessageRendersAsEscapedDataToastWithoutInlineSuccessBanner() throws Exception {
		// Real PRG redirect: POST /roles (non-HTMX) -> 302 -> GET /roles with flash attribute
		MvcResult createResult = mockMvc.perform(post("/admin/realms/acme/roles")
						.with(csrf())
						.cookie(adminSession)
						.param("name", "ops-editor")
						.param("description", "Ops editor"))
				.andExpect(status().is3xxRedirection())
				.andReturn();

		String location = createResult.getResponse().getHeader("Location");
		assertThat(location).isEqualTo("/admin/realms/acme/roles");

		mockMvc.perform(get(location).cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-warden-toast")))
				.andExpect(content().string(containsString("data-category=\"success\"")))
				.andExpect(content().string(containsString("ops-editor")))
				.andExpect(content().string(not(containsString("role=\"status\" class=\"alert\""))));

		// Also verify HTML escaping for special characters in flash toast attributes
		StringOutput rendered = new StringOutput();
		templateEngine.render("layout/main.jte", Map.of(
				"title", "Test",
				"localizer", localizer,
				"flashToasts", List.of(WardenToast.success("Role \"editor\" <script>")),
				"content", (Content) output -> output.writeContent("<p>ok</p>")
		), rendered);
		String html = rendered.toString();
		assertThat(html).contains("data-warden-toast");
		assertThat(html).contains("data-category=\"success\"");
		assertThat(html).contains("Role &#34;editor&#34; &lt;script>");
		assertThat(html).doesNotContain("<script>");
	}

	@Test
	void bulkAssignAndRemoveHtmxEndpointsEmitWardenToastTriggerHeader() throws Exception {
		Group engineering = groupService.create(acmeRealm.id(), "engineering", "Engineering");
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		User bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		Role editor = roleService.create(acmeRealm.id(), "editor", "Editor");
		Role viewer = roleService.create(acmeRealm.id(), "viewer", "Viewer");

		// 1. Group bulk add members
		MvcResult addMembersResult = mockMvc.perform(post("/admin/realms/acme/groups/" + engineering.id() + "/members")
						.with(csrf())
						.cookie(adminSession)
						.header("HX-Request", "true")
						.param("userIds", alice.id().toString(), bob.id().toString()))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("role=\"status\" class=\"alert\""))))
				.andReturn();
		assertSuccessToastHeader(addMembersResult, "2");

		// 2. Group remove member
		MvcResult removeMemberResult = mockMvc.perform(delete("/admin/realms/acme/groups/" + engineering.id() + "/members/" + bob.id())
						.with(csrf())
						.cookie(adminSession)
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andReturn();
		assertSuccessToastHeader(removeMemberResult, "bob");

		// 3. Group bulk assign roles
		MvcResult addGroupRolesResult = mockMvc.perform(post("/admin/realms/acme/groups/" + engineering.id() + "/roles")
						.with(csrf())
						.cookie(adminSession)
						.header("HX-Request", "true")
						.param("roleIds", editor.id().toString(), viewer.id().toString()))
				.andExpect(status().isOk())
				.andReturn();
		assertSuccessToastHeader(addGroupRolesResult, "2");

		// 4. Group remove role
		MvcResult removeGroupRoleResult = mockMvc.perform(delete("/admin/realms/acme/groups/" + engineering.id() + "/roles/" + viewer.id())
						.with(csrf())
						.cookie(adminSession)
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andReturn();
		assertSuccessToastHeader(removeGroupRoleResult, "viewer");

		// 5. User bulk assign roles
		MvcResult assignUserRolesResult = mockMvc.perform(post("/admin/realms/acme/users/" + bob.id() + "/roles")
						.with(csrf())
						.cookie(adminSession)
						.header("HX-Request", "true")
						.param("roleIds", editor.id().toString(), viewer.id().toString()))
				.andExpect(status().isOk())
				.andReturn();
		assertSuccessToastHeader(assignUserRolesResult, "2");

		// 6. User remove role
		MvcResult removeUserRoleResult = mockMvc.perform(delete("/admin/realms/acme/users/" + bob.id() + "/roles/" + viewer.id())
						.with(csrf())
						.cookie(adminSession)
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andReturn();
		assertSuccessToastHeader(removeUserRoleResult, "viewer");

		// 7. User bulk add groups
		MvcResult addUserGroupsResult = mockMvc.perform(post("/admin/realms/acme/users/" + bob.id() + "/groups")
						.with(csrf())
						.cookie(adminSession)
						.header("HX-Request", "true")
						.param("groupIds", engineering.id().toString()))
				.andExpect(status().isOk())
				.andReturn();
		assertSuccessToastHeader(addUserGroupsResult, "engineering");

		// 8. User remove group
		MvcResult removeUserGroupResult = mockMvc.perform(delete("/admin/realms/acme/users/" + bob.id() + "/groups/" + engineering.id())
						.with(csrf())
						.cookie(adminSession)
						.header("HX-Request", "true"))
				.andExpect(status().isOk())
				.andReturn();
		assertSuccessToastHeader(removeUserGroupResult, "engineering");
	}

	@Test
	void responsiveLayoutAndTableContainersPreventHorizontalOverflow() throws Exception {
		userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		roleService.create(acmeRealm.id(), "editor", "Editor");

		// Admin users list: proper sidebar+main shell, min-w-0, table-container, no md:overflow-visible
		mockMvc.perform(get("/admin/realms/acme/users").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<aside id=\"sidebar\" class=\"sidebar\"")))
				.andExpect(content().string(containsString("<main class=\"min-h-screen min-w-0 flex flex-col bg-background\"")))
				.andExpect(content().string(containsString("id=\"main-content\" tabindex=\"-1\" class=\"w-full min-w-0")))
				.andExpect(content().string(containsString("<div class=\"table-container\"")))
				.andExpect(content().string(not(containsString("md:overflow-visible"))));

		// Admin realms & roles lists: table-container without md:overflow-visible
		mockMvc.perform(get("/admin/realms").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<div class=\"table-container\"")))
				.andExpect(content().string(not(containsString("md:overflow-visible"))));

		mockMvc.perform(get("/admin/realms/acme/roles").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<div class=\"table-container\"")))
				.andExpect(content().string(not(containsString("md:overflow-visible"))));

		// Account layout: min-w-0 on main
		mockMvc.perform(get("/realms/master/account").cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<main class=\"flex-1 w-full min-w-0")))
				.andExpect(content().string(not(containsString("md:overflow-visible"))));

		// Compiled CSS keeps table-container scrollable and supports fixed floating dropdowns
		mockMvc.perform(get("/css/main.css"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString(".table-container .dropdown-menu>[data-popover]")))
				.andExpect(content().string(containsString("var(--warden-popover-top,0px)")))
				.andExpect(content().string(not(containsString(".table-container{overflow:visible}"))));

		// Centralized table dropdown positioning in warden-ui.js
		mockMvc.perform(get("/js/warden-ui.js"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("positionTableDropdown")))
				.andExpect(content().string(containsString("basecoat:popover")));
	}

	private void assertSuccessToastHeader(MvcResult result, String expectedSubstring) throws Exception {
		String header = result.getResponse().getHeader(WardenToastHeaders.HX_TRIGGER_HEADER);
		assertThat(header).isNotBlank();
		JsonNode root = this.jsonMapper.readTree(header);
		JsonNode toast = root.get(WardenToastHeaders.TOAST_EVENT_NAME);
		assertThat(toast).isNotNull();
		assertThat(toast.path("category").asString()).isEqualTo("success");
		assertThat(toast.path("title").asString()).contains(expectedSubstring);
	}

	private Cookie loginAsAdmin() throws Exception {
		MvcResult result = mockMvc.perform(post("/realms/master/login")
						.with(csrf())
						.param("username", "admin")
						.param("password", VALID_PASSWORD))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		Cookie sessionCookie = result.getResponse().getCookie("SESSION");
		if (sessionCookie == null) {
			throw new IllegalStateException("Expected SESSION cookie after admin login");
		}
		return sessionCookie;
	}

}
