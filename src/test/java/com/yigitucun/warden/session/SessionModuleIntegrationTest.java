package com.yigitucun.warden.session;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.AbstractModuleIntegrationTest;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.session.application.UserSessionsRevokedEvent;
import com.yigitucun.warden.session.domain.UserSession;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.modulith.test.ApplicationModuleTest;
import org.springframework.modulith.test.ApplicationModuleTest.BootstrapMode;
import org.springframework.modulith.test.AssertablePublishedEvents;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Sliced Spring Modulith integration test for the {@code session} module and its full
 * transitive dependency chain ({@code session -> user -> cache}), verifying session
 * revocation and {@link UserSessionsRevokedEvent} publication without loading
 * {@code oauth2} or {@code security}.
 */
@ApplicationModuleTest(mode = BootstrapMode.ALL_DEPENDENCIES)
class SessionModuleIntegrationTest extends AbstractModuleIntegrationTest {

	@Autowired
	private UserSessionService userSessionService;

	@Autowired
	private UserService userService;

	@Autowired
	private CacheInvalidationService cacheInvalidationService;

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private ObjectProvider<RealmService> realmServiceProvider;

	@Autowired
	private ObjectProvider<OAuth2ClientService> oauth2ClientServiceProvider;

	private final List<UUID> seededRealmIds = new ArrayList<>();

	@AfterEach
	void tearDown() {
		for (UUID realmId : this.seededRealmIds) {
			this.jdbcClient.sql("DELETE FROM user_sessions WHERE realm_id = :realmId")
					.param("realmId", realmId)
					.update();
			this.jdbcClient.sql("DELETE FROM users WHERE realm_id = :realmId")
					.param("realmId", realmId)
					.update();
			this.jdbcClient.sql("DELETE FROM realms WHERE id = :realmId")
					.param("realmId", realmId)
					.update();
		}
		this.seededRealmIds.clear();
	}

	@Test
	void bootstrapsOnlySessionUserAndCacheDependencyTree() {
		assertThat(this.userSessionService).isNotNull();
		assertThat(this.userService).isNotNull();
		assertThat(this.cacheInvalidationService).isNotNull();
		assertThat(this.realmServiceProvider.getIfAvailable()).isNull();
		assertThat(this.oauth2ClientServiceProvider.getIfAvailable()).isNull();
	}

	@Test
	void singleAndBulkSessionRevocationsPublishUserSessionsRevokedEvents(AssertablePublishedEvents events) {
		UUID realmId = seedTestRealm();
		User user = this.userService.create(
				realmId,
				"mod-alice-" + UUID.randomUUID().toString().substring(0, 6),
				"alice@modulith.test",
				"Alice",
				"Modulith"
		);

		UserSession sessionOne = this.userSessionService.recordSession(
				realmId, user.id(), "sid-1-" + UUID.randomUUID(), "127.0.0.1", "ModulithTest/1.0");
		UserSession sessionTwo = this.userSessionService.recordSession(
				realmId, user.id(), "sid-2-" + UUID.randomUUID(), "127.0.0.1", "ModulithTest/1.0");

		UserSession revokedOne = this.userSessionService.revokeSession(realmId, sessionOne.id());
		assertThat(revokedOne.isRevoked()).isTrue();
		assertThat(events).contains(UserSessionsRevokedEvent.class)
				.matching(event -> event.realmId().equals(realmId)
						&& event.userId().equals(user.id())
						&& event.scope() == UserSessionsRevokedEvent.Scope.SINGLE_SESSION
						&& event.oidcSids().contains(sessionOne.oidcSid()));

		int revokedCount = this.userSessionService.revokeAllUserSessions(realmId, user.id());
		assertThat(revokedCount).isEqualTo(1);
		assertThat(this.userSessionService.isRevoked(sessionTwo.sessionId())).isTrue();
		assertThat(events).contains(UserSessionsRevokedEvent.class)
				.matching(event -> event.realmId().equals(realmId)
						&& event.userId().equals(user.id())
						&& event.scope() == UserSessionsRevokedEvent.Scope.ALL_USER_SESSIONS
						&& event.oidcSids().contains(sessionTwo.oidcSid()));
	}

	private UUID seedTestRealm() {
		UUID realmId = UUID.randomUUID();
		String slug = "mod-sess-" + realmId.toString().substring(0, 8);
		Instant now = Instant.now();
		this.jdbcClient.sql("""
				INSERT INTO realms (id, name, display_name, enabled, created_at, updated_at)
				VALUES (:id, :name, :displayName, true, :now, :now)
				""")
				.param("id", realmId)
				.param("name", slug)
				.param("displayName", "Session Pilot Realm")
				.param("now", java.sql.Timestamp.from(now))
				.update();
		this.seededRealmIds.add(realmId);
		return realmId;
	}

}
