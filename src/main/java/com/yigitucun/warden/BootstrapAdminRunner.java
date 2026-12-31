package com.yigitucun.warden;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

import javax.sql.DataSource;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmAlreadyExistsException;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.stereotype.Component;

@Component
@Profile("!test")
@Order(Ordered.LOWEST_PRECEDENCE)
public class BootstrapAdminRunner implements ApplicationRunner {

	public static final long ADVISORY_LOCK_KEY = 0x57415244454E4253L; // "WARDENBS"

	private static final Logger log = LoggerFactory.getLogger(BootstrapAdminRunner.class);

	private final RealmService realmService;
	private final UserService userService;
	private final CredentialService credentialService;
	private final RoleService roleService;
	private final @Nullable DataSource dataSource;
	private final String adminUsername;
	private final String adminPassword;

	@Autowired
	public BootstrapAdminRunner(
			RealmService realmService,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			@Nullable DataSource dataSource,
			@Value("${warden.bootstrap.admin-username:admin}") String adminUsername,
			@Value("${warden.bootstrap.admin-password:}") String adminPassword
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.credentialService = credentialService;
		this.roleService = roleService;
		this.dataSource = dataSource;
		this.adminUsername = adminUsername;
		this.adminPassword = adminPassword;
	}

	public BootstrapAdminRunner(
			RealmService realmService,
			UserService userService,
			CredentialService credentialService,
			RoleService roleService,
			String adminUsername,
			String adminPassword
	) {
		this(realmService, userService, credentialService, roleService, null, adminUsername, adminPassword);
	}

	@Override
	public void run(ApplicationArguments args) {
		if (this.dataSource == null) {
			runBootstrap();
			return;
		}
		try (Connection lockConnection = this.dataSource.getConnection()) {
			acquireAdvisoryLock(lockConnection);
			try {
				runBootstrap();
			}
			finally {
				releaseAdvisoryLock(lockConnection);
			}
		}
		catch (SQLException ex) {
			throw new DataAccessResourceFailureException("Failed to coordinate bootstrap advisory lock", ex);
		}
	}

	private void runBootstrap() {
		Realm masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> {
					try {
						Realm created = this.realmService.create(Realm.MASTER_NAME, "Master");
						log.info("Bootstrapped realm '{}'", created.name());
						return created;
					}
					catch (RealmAlreadyExistsException ex) {
						return this.realmService.getByName(Realm.MASTER_NAME);
					}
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
					// Runs strictly outside any enclosing DB transaction so Argon2id hashing never holds a connection.
					this.credentialService.setPassword(masterRealm.id(), created.id(), this.adminPassword);
					return created;
				});

		this.roleService.assignRoleToUser(masterRealm.id(), admin.id(), adminRole.id());
		log.info("Bootstrapped initial admin user '{}' in realm '{}'", admin.username(), masterRealm.name());
	}

	private static void acquireAdvisoryLock(Connection connection) throws SQLException {
		try (PreparedStatement stmt = connection.prepareStatement("SELECT pg_advisory_lock(?)")) {
			stmt.setLong(1, ADVISORY_LOCK_KEY);
			stmt.execute();
			if (!connection.getAutoCommit()) {
				connection.commit();
			}
		}
	}

	private static void releaseAdvisoryLock(Connection connection) {
		try (PreparedStatement stmt = connection.prepareStatement("SELECT pg_advisory_unlock(?)")) {
			stmt.setLong(1, ADVISORY_LOCK_KEY);
			stmt.execute();
			if (!connection.getAutoCommit()) {
				connection.commit();
			}
		}
		catch (SQLException ex) {
			log.warn("Failed to release bootstrap advisory lock: {}", ex.getMessage());
		}
	}

}
