package com.yigitucun.warden.realm;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractModuleIntegrationTest;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.realm.application.RealmCreatedEvent;
import com.yigitucun.warden.realm.application.RealmSecurityPolicyUpdatedEvent;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.modulith.test.ApplicationModuleTest;
import org.springframework.modulith.test.ApplicationModuleTest.BootstrapMode;
import org.springframework.modulith.test.AssertablePublishedEvents;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Sliced Spring Modulith integration test for the {@code realm} module and its direct
 * dependency ({@code cache}), verifying persistence, caching, and published domain events
 * without bootstrapping unrelated feature modules.
 */
@ApplicationModuleTest(mode = BootstrapMode.DIRECT_DEPENDENCIES)
class RealmModuleIntegrationTest extends AbstractModuleIntegrationTest {

	@Autowired
	private RealmService realmService;

	@Autowired
	private CacheInvalidationService cacheInvalidationService;

	@Autowired
	private ObjectProvider<UserService> userServiceProvider;

	@Autowired
	private ObjectProvider<OAuth2ClientService> oauth2ClientServiceProvider;

	private final List<UUID> createdRealmIds = new ArrayList<>();

	@AfterEach
	void tearDown() {
		for (UUID realmId : this.createdRealmIds) {
			this.realmService.findById(realmId).ifPresent(realm -> this.realmService.delete(realm.id()));
		}
		this.createdRealmIds.clear();
		this.realmService.clearCache();
	}

	@Test
	void bootstrapsOnlyRealmAndDirectCacheDependency() {
		assertThat(this.realmService).isNotNull();
		assertThat(this.cacheInvalidationService).isNotNull();
		assertThat(this.userServiceProvider.getIfAvailable()).isNull();
		assertThat(this.oauth2ClientServiceProvider.getIfAvailable()).isNull();
	}

	@Test
	void createAndSecurityPolicyUpdatePublishDomainEvents(AssertablePublishedEvents events) {
		String slug = "mod-realm-" + UUID.randomUUID().toString().substring(0, 8);
		Realm created = this.realmService.create(slug, "Modulith Pilot Realm");
		this.createdRealmIds.add(created.id());

		assertThat(events).contains(RealmCreatedEvent.class)
				.matching(event -> event.realmId().equals(created.id()));

		Realm updated = this.realmService.updateSecurityPolicy(
				created.id(),
				12,
				true,
				true,
				true,
				false,
				true,
				7,
				600
		);

		assertThat(updated.passwordMinLength()).isEqualTo(12);
		assertThat(events).contains(RealmSecurityPolicyUpdatedEvent.class)
				.matching(event -> event.realmId().equals(created.id())
						&& event.bruteForceEnabled()
						&& event.maxLoginFailures() == 7
						&& event.lockoutDurationSeconds() == 600);
	}

}
