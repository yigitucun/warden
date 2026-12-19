package com.yigitucun.warden.role.application;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RoleServiceIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private RoleRepository roleRepository;

	private Realm masterRealm;
	private Realm acmeRealm;
	private Realm globexRealm;
	private User acmeUser;
	private User globexUser;

	@BeforeEach
	void setUp() {
		masterRealm = realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");
		acmeUser = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		globexUser = userService.create(globexRealm.id(), "hank", "hank@globex.test", "Hank", "Scorpio");
	}

	@AfterEach
	void tearDown() {
		roleRepository.deleteAll();
		for (Realm realm : realmService.findAll()) {
			if (!realm.isMaster()) {
				userService.findAllByRealm(realm.id())
						.forEach(user -> userService.delete(realm.id(), user.id()));
				realmService.delete(realm.id());
			}
		}
	}

	@Test
	void createsListsAssignsRemovesAndDeletesRolesWithinRealm() {
		Role editor = roleService.create(acmeRealm.id(), "editor", "Can edit content");
		Role viewer = roleService.create(acmeRealm.id(), "viewer", null);

		assertThat(roleService.findAllByRealm(acmeRealm.id()))
				.extracting(Role::name)
				.containsExactly("editor", "viewer");

		assertThatThrownBy(() -> roleService.create(acmeRealm.id(), "editor", "Duplicate"))
				.isInstanceOf(RoleAlreadyExistsException.class);

		// Same role name is allowed in another realm
		Role globexEditor = roleService.create(globexRealm.id(), "editor", "Globex editor");
		assertThat(globexEditor.realmId()).isEqualTo(globexRealm.id());

		roleService.assignRoleToUser(acmeRealm.id(), acmeUser.id(), editor.id());
		roleService.assignRoleToUser(acmeRealm.id(), acmeUser.id(), editor.id()); // idempotent
		roleService.assignRoleToUser(acmeRealm.id(), acmeUser.id(), viewer.id());

		assertThat(roleService.findRoleNamesByUser(acmeRealm.id(), acmeUser.id()))
				.containsExactly("editor", "viewer");

		roleService.removeRoleFromUser(acmeRealm.id(), acmeUser.id(), viewer.id());
		assertThat(roleService.findRoleNamesByUser(acmeRealm.id(), acmeUser.id()))
				.containsExactly("editor");

		roleService.delete(acmeRealm.id(), editor.id());
		assertThat(roleService.findRoleNamesByUser(acmeRealm.id(), acmeUser.id())).isEmpty();
	}

	@Test
	void protectsMasterAdminRoleWhileAllowingNonMasterAdminRoleDeletion() {
		Role masterAdmin = roleService.getOrCreate(masterRealm.id(), Role.ADMIN_ROLE_NAME, "System admin");
		Role acmeAdmin = roleService.create(acmeRealm.id(), Role.ADMIN_ROLE_NAME, "Acme admin");

		assertThatThrownBy(() -> roleService.delete(masterRealm.id(), masterAdmin.id()))
				.isInstanceOf(SystemRoleProtectedException.class);

		roleService.delete(acmeRealm.id(), acmeAdmin.id());
		assertThat(roleService.findById(acmeRealm.id(), acmeAdmin.id())).isEmpty();
	}

	@Test
	void enforcesStrictCrossRealmIsolation() {
		Role globexRole = roleService.create(globexRealm.id(), "secret-ops", "Globex only");
		Role acmeRole = roleService.create(acmeRealm.id(), "acme-ops", "Acme only");

		assertThatThrownBy(() -> roleService.assignRoleToUser(acmeRealm.id(), acmeUser.id(), globexRole.id()))
				.isInstanceOf(RoleNotFoundException.class);

		assertThatThrownBy(() -> roleService.assignRoleToUser(acmeRealm.id(), globexUser.id(), acmeRole.id()))
				.isInstanceOf(UserNotFoundException.class);

		assertThatThrownBy(() -> roleService.delete(acmeRealm.id(), globexRole.id()))
				.isInstanceOf(RoleNotFoundException.class);

		assertThat(roleService.findById(globexRealm.id(), globexRole.id())).isPresent();
	}

}
