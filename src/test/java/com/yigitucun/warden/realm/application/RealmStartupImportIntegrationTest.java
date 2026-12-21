package com.yigitucun.warden.realm.application;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

@TestPropertySource(properties = {
		"warden.import.locations=classpath:realm-import/seed-realm.yaml",
		"warden.import.mode=skip-existing"
})
class RealmStartupImportIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private RealmStartupImportRunner startupImportRunner;

	@Autowired
	private RealmService realmService;

	@Autowired
	private RealmBrandingService realmBrandingService;

	@Autowired
	private RealmForwardAuthService realmForwardAuthService;

	@Autowired
	private RoleService roleService;

	@Autowired
	private GroupService groupService;

	@Autowired
	private OAuth2ClientService oauth2ClientService;

	@Autowired
	private JdbcClient jdbcClient;

	@AfterEach
	void tearDown() {
		this.realmService.findByName("seeded-startup").ifPresent(realm -> {
			this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :realmId").param("realmId", realm.id()).update();
			this.jdbcClient.sql("DELETE FROM groups WHERE realm_id = :realmId").param("realmId", realm.id()).update();
			this.jdbcClient.sql("DELETE FROM roles WHERE realm_id = :realmId").param("realmId", realm.id()).update();
			this.realmService.delete(realm.id());
		});
	}

	@Test
	void startupDeclarativeImportSeedsRealmAndIsIdempotentOnSubsequentRuns() {
		Realm seeded = this.realmService.getByName("seeded-startup");
		assertThat(seeded.displayName()).isEqualTo("Seeded Startup Realm");
		assertThat(seeded.passwordMinLength()).isEqualTo(10);
		assertThat(this.realmBrandingService.getOrDefaults(seeded.id()).displayName()).isEqualTo("Seeded Brand");
		assertThat(this.realmForwardAuthService.getOrDefaults(seeded.id()).enabled()).isTrue();
		assertThat(this.roleService.findAllByRealm(seeded.id()))
				.extracting(Role::name)
				.containsExactly("editor", "viewer");
		Group ops = this.groupService.findByName(seeded.id(), "ops").orElseThrow();
		assertThat(this.groupService.findRoles(seeded.id(), ops.id()))
				.extracting(Role::name)
				.containsExactly("editor", "viewer");
		assertThat(this.oauth2ClientService.findByClientId(seeded.id(), "cli-device")).isPresent();

		// Modify displayName locally and re-run startup runner -> skip-existing must keep local change untouched
		this.realmService.update(seeded.id(), "Locally Modified Name");
		this.startupImportRunner.run(new DefaultApplicationArguments());

		assertThat(this.realmService.getByName("seeded-startup").displayName())
				.isEqualTo("Locally Modified Name");
	}

}
