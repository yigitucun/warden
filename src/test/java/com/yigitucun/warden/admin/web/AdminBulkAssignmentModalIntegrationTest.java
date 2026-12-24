package com.yigitucun.warden.admin.web;

import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.forwardauth.application.ForwardAuthIdentityService;
import com.yigitucun.warden.forwardauth.application.ForwardAuthIdentityService.ForwardAuthUserSnapshot;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
class AdminBulkAssignmentModalIntegrationTest extends AbstractIntegrationTest {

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
	private GroupService groupService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private RoleRepository roleRepository;

	@Autowired
	private ForwardAuthIdentityService forwardAuthIdentityService;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm otherRealm;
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
		otherRealm = realmService.create("globex", "Globex Inc");
		adminSession = loginAsAdmin();
		jdbcClient.sql("DELETE FROM audit_logs").update();
		forwardAuthIdentityService.clearCache();
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM audit_logs").update();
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
		forwardAuthIdentityService.clearCache();
	}

	@Test
	void bulkAssignsGroupMembersAndGroupRolesIdempotentlyAndInvalidatesForwardAuthCache() throws Exception {
		Group engineering = groupService.create(acmeRealm.id(), "engineering", "Engineering");
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "A");
		User bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "B");
		Role devRole = roleService.create(acmeRealm.id(), "developer", "Developer");
		Role opsRole = roleService.create(acmeRealm.id(), "ops", "Operations");

		// Prime Forward-Auth cache for Alice before any assignments
		ForwardAuthUserSnapshot initial = forwardAuthIdentityService.resolveActiveUser(acmeRealm.id(), alice.id()).orElseThrow();
		assertThat(initial.groups()).isEmpty();
		assertThat(initial.effectiveRoles()).isEmpty();

		// Bulk add members
		mockMvc.perform(post("/admin/realms/acme/groups/" + engineering.id() + "/members")
						.with(csrf())
						.header("HX-Request", "true")
						.param("userIds", alice.id().toString(), bob.id().toString())
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("alice")))
				.andExpect(content().string(containsString("bob")))
				.andExpect(header().string("HX-Trigger", containsString("Added 2 members to group.")));

		assertThat(groupService.findMembers(acmeRealm.id(), engineering.id()))
				.extracting(User::username)
				.containsExactly("alice", "bob");
		assertThat(countAuditActions(acmeRealm.id(), AuditAction.GROUP_MEMBER_ADDED)).isEqualTo(2);

		// Forward-Auth cache should reflect new group membership immediately
		ForwardAuthUserSnapshot afterMembers = forwardAuthIdentityService.resolveActiveUser(acmeRealm.id(), alice.id()).orElseThrow();
		assertThat(afterMembers.groups()).containsExactly("engineering");

		// Re-posting same members is idempotent and writes no duplicate audit entries
		mockMvc.perform(post("/admin/realms/acme/groups/" + engineering.id() + "/members")
						.with(csrf())
						.header("HX-Request", "true")
						.param("userIds", alice.id().toString(), bob.id().toString())
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("already members")));
		assertThat(countAuditActions(acmeRealm.id(), AuditAction.GROUP_MEMBER_ADDED)).isEqualTo(2);

		// Bulk assign roles to group
		mockMvc.perform(post("/admin/realms/acme/groups/" + engineering.id() + "/roles")
						.with(csrf())
						.header("HX-Request", "true")
						.param("roleIds", devRole.id().toString(), opsRole.id().toString())
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("developer")))
				.andExpect(content().string(containsString("ops")))
				.andExpect(header().string("HX-Trigger", containsString("Assigned 2 roles to group.")));

		assertThat(countAuditActions(acmeRealm.id(), AuditAction.GROUP_ROLE_ASSIGNED)).isEqualTo(2);

		// Forward-Auth cache invalidated at realm scope so Alice inherits both group roles
		ForwardAuthUserSnapshot afterGroupRoles = forwardAuthIdentityService.resolveActiveUser(acmeRealm.id(), alice.id()).orElseThrow();
		assertThat(afterGroupRoles.effectiveRoles()).containsExactly("developer", "ops");
	}

	@Test
	void bulkAssignsUserGroupsAndUserRolesIdempotentlyAndInvalidatesForwardAuthCache() throws Exception {
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "A");
		Group alpha = groupService.create(acmeRealm.id(), "alpha", "Alpha");
		Group beta = groupService.create(acmeRealm.id(), "beta", "Beta");
		Role reader = roleService.create(acmeRealm.id(), "reader", "Reader");
		Role writer = roleService.create(acmeRealm.id(), "writer", "Writer");

		// Prime Forward-Auth cache
		ForwardAuthUserSnapshot initial = forwardAuthIdentityService.resolveActiveUser(acmeRealm.id(), alice.id()).orElseThrow();
		assertThat(initial.groups()).isEmpty();
		assertThat(initial.effectiveRoles()).isEmpty();

		// Bulk add user to groups
		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/groups")
						.with(csrf())
						.header("HX-Request", "true")
						.param("groupIds", alpha.id().toString(), beta.id().toString())
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("alpha")))
				.andExpect(content().string(containsString("beta")))
				.andExpect(header().string("HX-Trigger", containsString("Added user to 2 groups.")));

		assertThat(groupService.findGroupNamesByUser(acmeRealm.id(), alice.id()))
				.containsExactly("alpha", "beta");

		ForwardAuthUserSnapshot afterGroups = forwardAuthIdentityService.resolveActiveUser(acmeRealm.id(), alice.id()).orElseThrow();
		assertThat(afterGroups.groups()).containsExactly("alpha", "beta");

		// Bulk assign direct roles to user
		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/roles")
						.with(csrf())
						.header("HX-Request", "true")
						.param("roleIds", reader.id().toString(), writer.id().toString())
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("reader")))
				.andExpect(content().string(containsString("writer")))
				.andExpect(header().string("HX-Trigger", containsString("Assigned 2 roles to user.")));

		assertThat(countAuditActions(acmeRealm.id(), AuditAction.USER_ROLE_ASSIGNED)).isEqualTo(2);

		ForwardAuthUserSnapshot afterRoles = forwardAuthIdentityService.resolveActiveUser(acmeRealm.id(), alice.id()).orElseThrow();
		assertThat(afterRoles.effectiveRoles()).containsExactly("reader", "writer");

		// Idempotent repeat does not add duplicate audit entries
		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/roles")
						.with(csrf())
						.header("HX-Request", "true")
						.param("roleIds", reader.id().toString(), writer.id().toString())
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Trigger", containsString("already assigned")));
		assertThat(countAuditActions(acmeRealm.id(), AuditAction.USER_ROLE_ASSIGNED)).isEqualTo(2);
	}

	@Test
	void rejectsEmptySelectionOverMaxLimitAndCrossRealmBulkIdsAtomically() throws Exception {
		Group engineering = groupService.create(acmeRealm.id(), "engineering", "Engineering");
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "A");
		User crossRealmUser = userService.create(otherRealm.id(), "hank", "hank@globex.test", "Hank", "S");
		Role acmeRole = roleService.create(acmeRealm.id(), "editor", "Editor");
		Role crossRealmRole = roleService.create(otherRealm.id(), "globex-admin", "Globex");
		Group crossRealmGroup = groupService.create(otherRealm.id(), "globex-team", "Globex team");

		// Empty selection -> 400
		mockMvc.perform(post("/admin/realms/acme/groups/" + engineering.id() + "/members")
						.with(csrf())
						.cookie(adminSession))
				.andExpect(status().isBadRequest());

		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/roles")
						.with(csrf())
						.cookie(adminSession))
				.andExpect(status().isBadRequest());

		// > 50 unique IDs -> 400
		String[] fiftyOneIds = new String[51];
		for (int i = 0; i < 51; i++) {
			fiftyOneIds[i] = UUID.randomUUID().toString();
		}
		mockMvc.perform(post("/admin/realms/acme/groups/" + engineering.id() + "/members")
						.with(csrf())
						.param("userIds", fiftyOneIds)
						.cookie(adminSession))
				.andExpect(status().isBadRequest());

		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/groups")
						.with(csrf())
						.param("groupIds", fiftyOneIds)
						.cookie(adminSession))
				.andExpect(status().isBadRequest());

		// Cross-realm mix -> 404 and valid same-realm item is NOT added (atomic)
		mockMvc.perform(post("/admin/realms/acme/groups/" + engineering.id() + "/members")
						.with(csrf())
						.param("userIds", alice.id().toString(), crossRealmUser.id().toString())
						.cookie(adminSession))
				.andExpect(status().isNotFound());
		assertThat(groupService.findMembers(acmeRealm.id(), engineering.id())).isEmpty();

		mockMvc.perform(post("/admin/realms/acme/groups/" + engineering.id() + "/roles")
						.with(csrf())
						.param("roleIds", acmeRole.id().toString(), crossRealmRole.id().toString())
						.cookie(adminSession))
				.andExpect(status().isNotFound());
		assertThat(groupService.findRoles(acmeRealm.id(), engineering.id())).isEmpty();

		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/groups")
						.with(csrf())
						.param("groupIds", engineering.id().toString(), crossRealmGroup.id().toString())
						.cookie(adminSession))
				.andExpect(status().isNotFound());
		assertThat(groupService.findGroupsByUser(acmeRealm.id(), alice.id())).isEmpty();

		mockMvc.perform(post("/admin/realms/acme/users/" + alice.id() + "/roles")
						.with(csrf())
						.param("roleIds", acmeRole.id().toString(), crossRealmRole.id().toString())
						.cookie(adminSession))
				.andExpect(status().isNotFound());
		assertThat(roleService.findRolesByUser(acmeRealm.id(), alice.id())).isEmpty();
	}

	@Test
	void rendersDialogModalsHidesSinglePagePaginationAndOutputsCheckboxCandidatesWithCsrf() throws Exception {
		Group engineering = groupService.create(acmeRealm.id(), "engineering", "Engineering");
		User alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "A");
		User bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "B");
		User charlie = userService.create(acmeRealm.id(), "charlie", "charlie@acme.test", "Charlie", "C");
		groupService.addMember(acmeRealm.id(), engineering.id(), alice.id());
		groupService.addMember(acmeRealm.id(), engineering.id(), bob.id());

		// Single page (size=25, 2 members): dialog present, CSRF present, pagination hidden, no inline onclick
		mockMvc.perform(get("/admin/realms/acme/groups/" + engineering.id() + "/members")
						.header("HX-Request", "true")
						.param("page", "0")
						.param("size", "25")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<dialog id=\"group-members-add-dialog\"")))
				.andExpect(content().string(containsString("data-multiselect-modal")))
				.andExpect(content().string(containsString("data-multiselect-param=\"userIds\"")))
				.andExpect(content().string(containsString("name=\"_csrf\"")))
				.andExpect(content().string(not(containsString("onclick="))))
				.andExpect(content().string(not(containsString("onpointerdown="))))
				.andExpect(content().string(not(containsString("Page 1 of 1"))));

		// Multi-page (size=1, 2 members -> totalPages=2): pagination IS rendered
		mockMvc.perform(get("/admin/realms/acme/groups/" + engineering.id() + "/members")
						.header("HX-Request", "true")
						.param("page", "0")
						.param("size", "1")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Page 1 of 2")));

		// Candidates fragment uses checkbox multi-select markup without inline JS handlers
		mockMvc.perform(get("/admin/realms/acme/groups/" + engineering.id() + "/members/candidates")
						.param("q", "charlie")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("type=\"checkbox\"")))
				.andExpect(content().string(containsString("data-multiselect-checkbox")))
				.andExpect(content().string(containsString(charlie.id().toString())))
				.andExpect(content().string(not(containsString("onclick="))));

		// User groups & roles tabs render their respective <dialog> modals
		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id())
						.param("tab", "groups")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<dialog id=\"user-groups-add-dialog\"")))
				.andExpect(content().string(containsString("data-multiselect-param=\"groupIds\"")));

		mockMvc.perform(get("/admin/realms/acme/users/" + alice.id())
						.param("tab", "roles")
						.cookie(adminSession))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<dialog id=\"user-roles-assign-dialog\"")))
				.andExpect(content().string(containsString("data-multiselect-param=\"roleIds\"")));
	}

	private long countAuditActions(UUID realmId, AuditAction action) {
		Long count = jdbcClient.sql("""
				SELECT COUNT(*)
				FROM audit_logs
				WHERE realm_id = :realmId AND action = :action
				""")
				.param("realmId", realmId)
				.param("action", action.name())
				.query(Long.class)
				.single();
		return count != null ? count : 0L;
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
