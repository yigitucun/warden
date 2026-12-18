package com.yigitucun.warden.user.application;

import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.user.infrastructure.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UserServiceIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private UserService userService;

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private RealmService realmService;

	private UUID realmAId;
	private UUID realmBId;

	@BeforeEach
	void setUp() {
		realmAId = realmService.create("acme", "Acme Corp").id();
		realmBId = realmService.create("globex", "Globex Corp").id();
	}

	@AfterEach
	void tearDown() {
		userRepository.deleteAll();
		realmService.findAll().stream()
				.filter(realm -> !realm.isMaster())
				.forEach(realm -> realmService.delete(realm.id()));
	}

	@Test
	void supportsFullUserLifecycleWithinRealm() {
		User created = userService.create(realmAId, "  alice  ", "  ALICE@ACME.COM ", " Alice ", " Smith ");
		assertThat(created.id()).isNotNull();
		assertThat(created.username()).isEqualTo("alice");
		assertThat(created.email()).isEqualTo("alice@acme.com");
		assertThat(created.enabled()).isTrue();
		assertThat(created.emailVerified()).isFalse();

		assertThat(userService.findById(realmAId, created.id())).contains(created);
		assertThat(userService.getById(realmAId, created.id())).isEqualTo(created);
		assertThat(userService.findByUsername(realmAId, "alice")).contains(created);
		assertThat(userService.findByEmail(realmAId, "ALICE@ACME.COM")).contains(created);
		assertThat(userService.findAllByRealm(realmAId)).containsExactly(created);

		User verified = userService.setEmailVerified(realmAId, created.id(), true);
		assertThat(verified.emailVerified()).isTrue();

		User sameEmailUpdated = userService.updateProfile(realmAId, created.id(), "alice@acme.com", "Alice", "Jones");
		assertThat(sameEmailUpdated.lastName()).isEqualTo("Jones");
		assertThat(sameEmailUpdated.emailVerified()).isTrue();

		User newEmailUpdated = userService.updateProfile(realmAId, created.id(), "alice.jones@acme.com", "Alice", "Jones");
		assertThat(newEmailUpdated.email()).isEqualTo("alice.jones@acme.com");
		assertThat(newEmailUpdated.emailVerified()).isFalse();

		User disabled = userService.setEnabled(realmAId, created.id(), false);
		assertThat(disabled.enabled()).isFalse();

		userService.delete(realmAId, created.id());
		assertThat(userService.findById(realmAId, created.id())).isEmpty();
	}

	@Test
	void allowsSameUsernameAndEmailInDifferentRealms() {
		User realmAUser = userService.create(realmAId, "alice", "alice@example.com", "Alice", "Acme");
		User realmBUser = userService.create(realmBId, "alice", "ALICE@EXAMPLE.COM", "Alice", "Globex");

		assertThat(realmAUser.id()).isNotEqualTo(realmBUser.id());
		assertThat(userService.findAllByRealm(realmAId)).containsExactly(realmAUser);
		assertThat(userService.findAllByRealm(realmBId)).containsExactly(realmBUser);
	}

	@Test
	void rejectsDuplicateUsernameAndEmailWithinSameRealm() {
		userService.create(realmAId, "alice", "alice@acme.com", "Alice", "One");
		User bob = userService.create(realmAId, "bob", "bob@acme.com", "Bob", "Two");

		assertThatThrownBy(() -> userService.create(realmAId, "alice", "other@acme.com", null, null))
				.isInstanceOf(UserAlreadyExistsException.class);
		assertThatThrownBy(() -> userService.create(realmAId, "charlie", "ALICE@ACME.COM", null, null))
				.isInstanceOf(UserAlreadyExistsException.class);
		assertThatThrownBy(() -> userService.updateProfile(realmAId, bob.id(), "ALICE@ACME.COM", "Bob", "Two"))
				.isInstanceOf(UserAlreadyExistsException.class);
	}

	@Test
	void preventsCrossRealmReadUpdateAndDelete() {
		User realmAUser = userService.create(realmAId, "alice", "alice@acme.com", "Alice", "Smith");

		assertThat(userService.findById(realmBId, realmAUser.id())).isEmpty();
		assertThat(userService.findByUsername(realmBId, "alice")).isEmpty();
		assertThat(userService.findByEmail(realmBId, "alice@acme.com")).isEmpty();
		assertThat(userService.findAllByRealm(realmBId)).isEmpty();

		assertThatThrownBy(() -> userService.getById(realmBId, realmAUser.id()))
				.isInstanceOf(UserNotFoundException.class);
		assertThatThrownBy(() -> userService.updateProfile(realmBId, realmAUser.id(), "hacked@globex.com", "Evil", "User"))
				.isInstanceOf(UserNotFoundException.class);
		assertThatThrownBy(() -> userService.setEnabled(realmBId, realmAUser.id(), false))
				.isInstanceOf(UserNotFoundException.class);
		assertThatThrownBy(() -> userService.setEmailVerified(realmBId, realmAUser.id(), true))
				.isInstanceOf(UserNotFoundException.class);
		assertThatThrownBy(() -> userService.delete(realmBId, realmAUser.id()))
				.isInstanceOf(UserNotFoundException.class);

		User intact = userService.getById(realmAId, realmAUser.id());
		assertThat(intact).isEqualTo(realmAUser);
	}

}
