package com.yigitucun.warden;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
@Profile("!test")
@Order(Ordered.LOWEST_PRECEDENCE)
public class BootstrapAdminRunner implements ApplicationRunner {

	private static final Logger log = LoggerFactory.getLogger(BootstrapAdminRunner.class);

	private final RealmService realmService;
	private final UserService userService;
	private final CredentialService credentialService;
	private final RoleService roleService;
	private final String adminUsername;
	private final String adminPassword;

	public BootstrapAdminRunner(
			RealmService realmService,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			@Value("${warden.bootstrap.admin-username:admin}") String adminUsername,
			@Value("${warden.bootstrap.admin-password:}") String adminPassword
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.credentialService = credentialService;
		this.roleService = roleService;
		this.adminUsername = adminUsername;
		this.adminPassword = adminPassword;
	}

	@Override
	@Transactional
	public void run(ApplicationArguments args) {
		Realm masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> {
					Realm created = this.realmService.create(Realm.MASTER_NAME, "Master");
					log.info("Bootstrapped realm '{}'", created.name());
					return created;
				});

		Role adminRole = this.roleService.getOrCreate(
				masterRealm.id(),
				Role.ADMIN_ROLE_NAME,
				"System administrator role"
		);

		if (this.roleService.hasAnyUserWithRole(masterRealm.id(), adminRole.id())) {
			return;
		}

		if (this.adminPassword == null || this.adminPassword.isBlank()) {
			log.warn(
					"No administrator exists in realm '{}'. Set WARDEN_BOOTSTRAP_ADMIN_PASSWORD to bootstrap the initial admin user.",
					Realm.MASTER_NAME
			);
			return;
		}

		this.credentialService.validatePassword(masterRealm.id(), this.adminPassword);

		String username = (this.adminUsername == null || this.adminUsername.isBlank())
				? "admin"
				: this.adminUsername.trim();
		String email = username + "@warden.local";

		User admin = this.userService.findByUsername(masterRealm.id(), username)
				.orElseGet(() -> {
					User created = this.userService.create(
							masterRealm.id(),
							username,
							email,
							"Admin",
							"User"
					);
					this.credentialService.setPassword(masterRealm.id(), created.id(), this.adminPassword);
					return created;
				});

		this.roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());
		log.info("Bootstrapped initial admin user '{}' in realm '{}'", admin.username(), masterRealm.name());
	}

}
