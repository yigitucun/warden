package com.yigitucun.warden;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@Profile("dev")
public class DevDataSeeder implements ApplicationRunner {

	private static final Logger log = LoggerFactory.getLogger(DevDataSeeder.class);

	private static final String DEFAULT_ADMIN_USERNAME = "admin";
	private static final String DEFAULT_ADMIN_PASSWORD = "admin123";
	private static final String DEFAULT_ADMIN_EMAIL = "admin@warden.local";

	private final RealmService realmService;
	private final UserService userService;
	private final CredentialService credentialService;

	public DevDataSeeder(
			RealmService realmService,
			UserService userService,
			CredentialService credentialService
	) {
		this.realmService = realmService;
		this.userService = userService;
		this.credentialService = credentialService;
	}

	@Override
	public void run(ApplicationArguments args) {
		Realm masterRealm = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> {
					Realm created = this.realmService.create(Realm.MASTER_NAME, "Master");
					log.info("Seeded dev realm '{}'", created.name());
					return created;
				});

		if (this.userService.findByUsername(masterRealm.id(), DEFAULT_ADMIN_USERNAME).isEmpty()) {
			User admin = this.userService.create(
					masterRealm.id(),
					DEFAULT_ADMIN_USERNAME,
					DEFAULT_ADMIN_EMAIL,
					"Admin",
					"User"
			);
			this.credentialService.setPassword(masterRealm.id(), admin.id(), DEFAULT_ADMIN_PASSWORD);
			log.info("Seeded dev user '{}' in realm '{}'", admin.username(), masterRealm.name());
		}
	}

}
