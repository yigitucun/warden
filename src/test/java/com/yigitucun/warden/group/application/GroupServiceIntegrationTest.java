package com.yigitucun.warden.group.application;

import java.util.List;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.role.infrastructure.RoleRepository;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.simple.JdbcClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class GroupServiceIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private RealmService realmService;

	@Autowired
	private UserService userService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private GroupService groupService;

	@Autowired
	private RoleRepository roleRepository;

	@Autowired
	private JdbcClient jdbcClient;

	private Realm acmeRealm;
	private Realm globexRealm;
	private User alice;
	private User bob;
	private User globexUser;

	@BeforeEach
	void setUp() {
		realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> realmService.create(Realm.MASTER_NAME, "Master"));
		acmeRealm = realmService.create("acme", "Acme Corp");
		globexRealm = realmService.create("globex", "Globex Inc");
		alice = userService.create(acmeRealm.id(), "alice", "alice@acme.test", "Alice", "Smith");
		bob = userService.create(acmeRealm.id(), "bob", "bob@acme.test", "Bob", "Jones");
		globexUser = userService.create(globexRealm.id(), "hank", "hank@globex.test", "Hank", "Scorpio");
	}

	@AfterEach
	void tearDown() {
		jdbcClient.sql("DELETE FROM groups").update();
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
	void createsUpdatesSearchesListsCountsAndDeletesFlatGroupsWithinRealm() {
		Group platform = groupService.create(acmeRealm.id(), "platform-team", "Platform engineering");
		Group qa = groupService.create(acmeRealm.id(), "qa", "Quality assurance");
		Role deployer = roleService.create(acmeRealm.id(), "deployer", "Deploy access");
		Role viewer = roleService.create(acmeRealm.id(), "viewer", "Read access");

		// Duplicate name in same realm is rejected, allowed in another realm
		assertThatThrownBy(() -> groupService.create(acmeRealm.id(), "platform-team", "Duplicate"))
				.isInstanceOf(GroupAlreadyExistsException.class);
		Group globexPlatform = groupService.create(globexRealm.id(), "platform-team", "Globex platform");
		assertThat(globexPlatform.realmId()).isEqualTo(globexRealm.id());

		// Invalid group names rejected
		assertThatThrownBy(() -> groupService.create(acmeRealm.id(), "   ", "Blank"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> groupService.create(acmeRealm.id(), "bad group!", "Invalid chars"))
				.isInstanceOf(IllegalArgumentException.class);

		// Add members & roles (idempotent)
		groupService.addMember(acmeRealm.id(), platform.id(), alice.id());
		groupService.addMember(acmeRealm.id(), platform.id(), alice.id());
		groupService.addMember(acmeRealm.id(), platform.id(), bob.id());
		groupService.addRole(acmeRealm.id(), platform.id(), deployer.id());
		groupService.addRole(acmeRealm.id(), platform.id(), deployer.id());
		groupService.addRole(acmeRealm.id(), platform.id(), viewer.id());

		List<GroupSummary> summaries = groupService.findSummariesByRealm(acmeRealm.id(), null);
		assertThat(summaries).hasSize(2);
		assertThat(summaries.getFirst().name()).isEqualTo("platform-team");
		assertThat(summaries.getFirst().memberCount()).isEqualTo(2);
		assertThat(summaries.getFirst().roleCount()).isEqualTo(2);
		assertThat(summaries.get(1).name()).isEqualTo("qa");
		assertThat(summaries.get(1).memberCount()).isZero();
		assertThat(summaries.get(1).roleCount()).isZero();

		assertThat(groupService.findSummariesByRealm(acmeRealm.id(), "qual"))
				.extracting(GroupSummary::name)
				.containsExactly("qa");

		// Update group name and description
		Group updated = groupService.update(acmeRealm.id(), qa.id(), "qa-automation", "QA and test automation");
		assertThat(updated.name()).isEqualTo("qa-automation");
		assertThat(updated.description()).isEqualTo("QA and test automation");

		assertThatThrownBy(() -> groupService.update(acmeRealm.id(), qa.id(), "platform-team", "Collision"))
				.isInstanceOf(GroupAlreadyExistsException.class);

		assertThat(groupService.findMembers(acmeRealm.id(), platform.id()))
				.extracting(User::username)
				.containsExactly("alice", "bob");
		assertThat(groupService.findRoles(acmeRealm.id(), platform.id()))
				.extracting(Role::name)
				.containsExactly("deployer", "viewer");
	}

	@Test
	void computesDeduplicatedSortedEffectiveRolesWithoutMutatingDirectUserRoles() {
		Role auditReader = roleService.create(acmeRealm.id(), "audit-reader", null);
		Role billingAdmin = roleService.create(acmeRealm.id(), "billing-admin", null);
		Role deployer = roleService.create(acmeRealm.id(), "deployer", null);
		Role viewer = roleService.create(acmeRealm.id(), "viewer", null);

		Group engineering = groupService.create(acmeRealm.id(), "engineering", "Engineering");
		Group finance = groupService.create(acmeRealm.id(), "finance", "Finance");

		// Direct roles on alice: viewer, deployer
		roleService.assignRoleToUser(acmeRealm.id(), alice.id(), viewer.id());
		roleService.assignRoleToUser(acmeRealm.id(), alice.id(), deployer.id());

		// Group roles: engineering -> [deployer, audit-reader], finance -> [billing-admin, audit-reader]
		groupService.addRole(acmeRealm.id(), engineering.id(), deployer.id());
		groupService.addRole(acmeRealm.id(), engineering.id(), auditReader.id());
		groupService.addRole(acmeRealm.id(), finance.id(), billingAdmin.id());
		groupService.addRole(acmeRealm.id(), finance.id(), auditReader.id());

		groupService.addMember(acmeRealm.id(), finance.id(), alice.id());
		groupService.addMember(acmeRealm.id(), engineering.id(), alice.id());

		// Group names are deterministically sorted
		assertThat(groupService.findGroupNamesByUser(acmeRealm.id(), alice.id()))
				.containsExactly("engineering", "finance");

		// Effective roles are deduplicated and deterministically sorted
		assertThat(groupService.findEffectiveRoleNamesByUser(acmeRealm.id(), alice.id()))
				.containsExactly("audit-reader", "billing-admin", "deployer", "viewer");

		// Direct user_roles table was NOT mutated with inherited roles
		assertThat(roleService.findRoleNamesByUser(acmeRealm.id(), alice.id()))
				.containsExactly("deployer", "viewer");

		// Inherited roles report sorted source group names
		List<InheritedUserRole> inherited = groupService.findInheritedRolesByUser(acmeRealm.id(), alice.id());
		assertThat(inherited).extracting(item -> item.role().name())
				.containsExactly("audit-reader", "billing-admin", "deployer");
		assertThat(inherited.getFirst().sourceGroupNames())
				.containsExactly("engineering", "finance");

		// Removing alice from engineering removes engineering's inherited contribution,
		// keeps direct 'deployer' role, and keeps 'audit-reader' via finance
		groupService.removeMember(acmeRealm.id(), engineering.id(), alice.id());
		assertThat(groupService.findEffectiveRoleNamesByUser(acmeRealm.id(), alice.id()))
				.containsExactly("audit-reader", "billing-admin", "deployer", "viewer");

		// Removing alice from finance removes 'audit-reader' and 'billing-admin', keeping direct roles intact
		groupService.removeMember(acmeRealm.id(), finance.id(), alice.id());
		assertThat(groupService.findEffectiveRoleNamesByUser(acmeRealm.id(), alice.id()))
				.containsExactly("deployer", "viewer");
		assertThat(roleService.findRoleNamesByUser(acmeRealm.id(), alice.id()))
				.containsExactly("deployer", "viewer");
	}

	@Test
	void enforcesStrictCrossRealmIsolationAndCascadeDeletes() {
		Group acmeGroup = groupService.create(acmeRealm.id(), "acme-ops", "Acme Ops");
		Group globexGroup = groupService.create(globexRealm.id(), "globex-ops", "Globex Ops");
		Role acmeRole = roleService.create(acmeRealm.id(), "acme-role", null);
		Role globexRole = roleService.create(globexRealm.id(), "globex-role", null);

		// Cross-realm member and role assignments are rejected
		assertThatThrownBy(() -> groupService.addMember(acmeRealm.id(), acmeGroup.id(), globexUser.id()))
				.isInstanceOf(UserNotFoundException.class);
		assertThatThrownBy(() -> groupService.addMember(acmeRealm.id(), globexGroup.id(), alice.id()))
				.isInstanceOf(GroupNotFoundException.class);
		assertThatThrownBy(() -> groupService.addRole(acmeRealm.id(), acmeGroup.id(), globexRole.id()))
				.isInstanceOf(RoleNotFoundException.class);
		assertThatThrownBy(() -> groupService.addRole(acmeRealm.id(), globexGroup.id(), acmeRole.id()))
				.isInstanceOf(GroupNotFoundException.class);
		assertThatThrownBy(() -> groupService.update(acmeRealm.id(), globexGroup.id(), "hijack", null))
				.isInstanceOf(GroupNotFoundException.class);
		assertThatThrownBy(() -> groupService.delete(acmeRealm.id(), globexGroup.id()))
				.isInstanceOf(GroupNotFoundException.class);

		// Cascade delete checks
		groupService.addMember(acmeRealm.id(), acmeGroup.id(), alice.id());
		groupService.addMember(acmeRealm.id(), acmeGroup.id(), bob.id());
		groupService.addRole(acmeRealm.id(), acmeGroup.id(), acmeRole.id());

		// Deleting user bob cascades out of user_groups
		userService.delete(acmeRealm.id(), bob.id());
		assertThat(groupService.findMembers(acmeRealm.id(), acmeGroup.id()))
				.extracting(User::username)
				.containsExactly("alice");

		// Deleting role acmeRole cascades out of group_roles
		roleService.delete(acmeRealm.id(), acmeRole.id());
		assertThat(groupService.findRoles(acmeRealm.id(), acmeGroup.id())).isEmpty();
		assertThat(groupService.findEffectiveRoleNamesByUser(acmeRealm.id(), alice.id())).isEmpty();

		// Deleting group cascades out of user_groups while preserving user alice
		Role secondRole = roleService.create(acmeRealm.id(), "second-role", null);
		groupService.addRole(acmeRealm.id(), acmeGroup.id(), secondRole.id());
		groupService.delete(acmeRealm.id(), acmeGroup.id());
		assertThat(userService.findById(acmeRealm.id(), alice.id())).isPresent();
		assertThat(roleService.findById(acmeRealm.id(), secondRole.id())).isPresent();
		assertThat(groupService.findGroupsByUser(acmeRealm.id(), alice.id())).isEmpty();

		// Deleting a realm with groups cascades groups deletion cleanly
		Realm tempRealm = realmService.create("ephemeral", "Ephemeral");
		Group tempGroup = groupService.create(tempRealm.id(), "temp-group", null);
		realmService.delete(tempRealm.id());
		Long remaining = jdbcClient.sql("SELECT COUNT(*) FROM groups WHERE id = :id")
				.param("id", tempGroup.id())
				.query(Long.class)
				.single();
		assertThat(remaining).isZero();
	}

	@Test
	void rejectsCrossRealmInsertsAtDatabaseLevelForUserGroupsAndGroupRoles() {
		Group acmeGroup = groupService.create(acmeRealm.id(), "acme-db-check", "Acme DB Check");
		Group globexGroup = groupService.create(globexRealm.id(), "globex-db-check", "Globex DB Check");
		Role acmeRole = roleService.create(acmeRealm.id(), "acme-db-role", null);
		Role globexRole = roleService.create(globexRealm.id(), "globex-db-role", null);

		// Cross-realm user_groups inserts fail composite FK checks
		assertThatThrownBy(() -> jdbcClient.sql(
				"INSERT INTO user_groups (realm_id, user_id, group_id) VALUES (:realmId, :userId, :groupId)")
				.param("realmId", acmeRealm.id())
				.param("userId", globexUser.id())
				.param("groupId", acmeGroup.id())
				.update())
				.isInstanceOf(DataIntegrityViolationException.class);

		assertThatThrownBy(() -> jdbcClient.sql(
				"INSERT INTO user_groups (realm_id, user_id, group_id) VALUES (:realmId, :userId, :groupId)")
				.param("realmId", acmeRealm.id())
				.param("userId", alice.id())
				.param("groupId", globexGroup.id())
				.update())
				.isInstanceOf(DataIntegrityViolationException.class);

		// Cross-realm group_roles inserts fail composite FK checks
		assertThatThrownBy(() -> jdbcClient.sql(
				"INSERT INTO group_roles (realm_id, group_id, role_id) VALUES (:realmId, :groupId, :roleId)")
				.param("realmId", acmeRealm.id())
				.param("groupId", acmeGroup.id())
				.param("roleId", globexRole.id())
				.update())
				.isInstanceOf(DataIntegrityViolationException.class);

		assertThatThrownBy(() -> jdbcClient.sql(
				"INSERT INTO group_roles (realm_id, group_id, role_id) VALUES (:realmId, :groupId, :roleId)")
				.param("realmId", acmeRealm.id())
				.param("groupId", globexGroup.id())
				.param("roleId", acmeRole.id())
				.update())
				.isInstanceOf(DataIntegrityViolationException.class);
	}

}
