package com.yigitucun.warden.realmconfig.application;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.forwardauth.application.RealmForwardAuthService;
import com.yigitucun.warden.group.application.GroupService;
import com.yigitucun.warden.group.domain.Group;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.core.io.ResourceLoader;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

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
	private RealmImportService realmImportService;

	@Autowired
	private ResourceLoader resourceLoader;

	@Autowired
	private IdentityProviderService identityProviderService;

	@Autowired
	private JdbcClient jdbcClient;

	@TempDir
	Path tempDir;

	@AfterEach
	void tearDown() {
		for (String slug : new String[] { "seeded-startup", "runner-allowlist", "runner-blocked" }) {
			this.realmService.findByName(slug).ifPresent(realm -> {
				this.jdbcClient.sql("DELETE FROM realm_identity_providers WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM oauth2_clients WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM groups WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.jdbcClient.sql("DELETE FROM roles WHERE realm_id = :realmId").param("realmId", realm.id()).update();
				this.realmService.delete(realm.id());
			});
		}
	}

	@Test
	void startupRunnerResolvesOnlyWardenImportSecretPrefix() throws Exception {
		Path allowedFile = this.tempDir.resolve("allowed.yaml");
		Files.writeString(allowedFile, """
				formatVersion: 1
				realm:
				  slug: runner-allowlist
				  displayName: Runner Allowlist
				  identityProviders:
				    - alias: github
				      preset: github
				      displayName: GitHub
				      enabled: true
				      clientId: gh-runner
				      clientSecret: "${WARDEN_IMPORT_SECRET_GITHUB}"
				      autoCreateUsers: true
				""");

		Path blockedFile = this.tempDir.resolve("blocked.yaml");
		Files.writeString(blockedFile, """
				formatVersion: 1
				realm:
				  slug: runner-blocked
				  displayName: Runner Blocked
				  identityProviders:
				    - alias: github
				      preset: github
				      displayName: GitHub
				      enabled: true
				      clientId: gh-blocked
				      clientSecret: "${WARDEN_SECURITY_MASTER_KEY}"
				      autoCreateUsers: true
				""");

		Map<String, String> env = Map.of(
				"WARDEN_IMPORT_SECRET_GITHUB", "runner-secret-ok",
				"WARDEN_SECURITY_MASTER_KEY", "must-never-resolve"
		);

		RealmStartupImportRunner allowedRunner = new RealmStartupImportRunner(
				this.realmImportService, this.resourceLoader, allowedFile.toString(), "skip-existing", env::get);
		allowedRunner.run(new DefaultApplicationArguments());

		Realm imported = this.realmService.getByName("runner-allowlist");
		var idp = this.identityProviderService.findByAlias(imported.id(), "github").orElseThrow();
		assertThat(this.identityProviderService.decryptClientSecret(idp)).isEqualTo("runner-secret-ok");

		RealmStartupImportRunner blockedRunner = new RealmStartupImportRunner(
				this.realmImportService, this.resourceLoader, blockedFile.toString(), "skip-existing", env::get);
		assertThatThrownBy(() -> blockedRunner.run(new DefaultApplicationArguments()))
				.isInstanceOf(RealmConfigException.class)
				.hasMessageContaining(RealmImportService.STARTUP_SECRET_ENV_PREFIX);
		assertThat(this.realmService.findByName("runner-blocked")).isEmpty();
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
