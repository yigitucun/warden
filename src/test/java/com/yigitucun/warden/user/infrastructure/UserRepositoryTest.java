package com.yigitucun.warden.user.infrastructure;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UserRepositoryTest extends AbstractIntegrationTest {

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
	void savesAndFindsUserWithinRealm() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		User saved = userRepository.save(User.create(realmAId, "alice", "alice@acme.com", "Alice", "Smith", now));

		assertThat(saved.id()).isNotNull();
		assertThat(saved.realmId()).isEqualTo(realmAId);
		assertThat(saved.username()).isEqualTo("alice");
		assertThat(saved.email()).isEqualTo("alice@acme.com");
		assertThat(saved.firstName()).isEqualTo("Alice");
		assertThat(saved.lastName()).isEqualTo("Smith");
		assertThat(saved.enabled()).isTrue();
		assertThat(saved.emailVerified()).isFalse();
		assertThat(saved.createdAt()).isEqualTo(now);
		assertThat(saved.updatedAt()).isEqualTo(now);

		assertThat(userRepository.findByRealmIdAndId(realmAId, saved.id())).contains(saved);
		assertThat(userRepository.findByRealmIdAndUsername(realmAId, "alice")).contains(saved);
		assertThat(userRepository.findByRealmIdAndEmail(realmAId, "alice@acme.com")).contains(saved);
		assertThat(userRepository.existsByRealmIdAndUsername(realmAId, "alice")).isTrue();
		assertThat(userRepository.existsByRealmIdAndEmail(realmAId, "alice@acme.com")).isTrue();
	}

	@Test
	void listsUsersOrderedByUsernameWithinRealmOnly() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		User charlie = userRepository.save(User.create(realmAId, "charlie", "charlie@acme.com", "Charlie", "Brown", now));
		User alice = userRepository.save(User.create(realmAId, "alice", "alice@acme.com", "Alice", "Smith", now));
		User bob = userRepository.save(User.create(realmBId, "bob", "bob@globex.com", "Bob", "Jones", now));

		assertThat(userRepository.findAllByRealmIdOrderByUsernameAsc(realmAId))
				.containsExactly(alice, charlie);
		assertThat(userRepository.findAllByRealmIdOrderByUsernameAsc(realmBId))
				.containsExactly(bob);
	}

	@Test
	void rejectsDuplicateUsernameInSameRealm() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		userRepository.save(User.create(realmAId, "alice", "alice1@acme.com", "Alice", "One", now));

		assertThatThrownBy(() -> userRepository.save(
				User.create(realmAId, "alice", "alice2@acme.com", "Alice", "Two", now)))
				.isInstanceOf(DuplicateKeyException.class);
	}

	@Test
	void rejectsDuplicateEmailInSameRealm() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		userRepository.save(User.create(realmAId, "alice1", "alice@acme.com", "Alice", "One", now));

		assertThatThrownBy(() -> userRepository.save(
				User.create(realmAId, "alice2", "alice@acme.com", "Alice", "Two", now)))
				.isInstanceOf(DuplicateKeyException.class);
	}

	@Test
	void allowsSameUsernameAndEmailInDifferentRealms() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		User realmAUser = userRepository.save(User.create(realmAId, "alice", "alice@example.com", "Alice", "Acme", now));
		User realmBUser = userRepository.save(User.create(realmBId, "alice", "alice@example.com", "Alice", "Globex", now));

		assertThat(realmAUser.id()).isNotNull();
		assertThat(realmBUser.id()).isNotNull();
		assertThat(realmAUser.id()).isNotEqualTo(realmBUser.id());
	}

	@Test
	void allowsMultipleUsersWithoutEmailInSameRealm() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		User first = userRepository.save(User.create(realmAId, "user1", null, null, null, now));
		User second = userRepository.save(User.create(realmAId, "user2", null, null, null, now));

		assertThat(first.id()).isNotNull();
		assertThat(second.id()).isNotNull();
		assertThat(first.email()).isNull();
		assertThat(second.email()).isNull();
	}

	@Test
	void isolatesUsersAcrossRealms() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		User realmAUser = userRepository.save(User.create(realmAId, "alice", "alice@acme.com", "Alice", "Smith", now));

		assertThat(userRepository.findByRealmIdAndId(realmBId, realmAUser.id())).isEmpty();
		assertThat(userRepository.findByRealmIdAndUsername(realmBId, "alice")).isEmpty();
		assertThat(userRepository.findByRealmIdAndEmail(realmBId, "alice@acme.com")).isEmpty();
		assertThat(userRepository.existsByRealmIdAndUsername(realmBId, "alice")).isFalse();
		assertThat(userRepository.existsByRealmIdAndEmail(realmBId, "alice@acme.com")).isFalse();
		assertThat(userRepository.findAllByRealmIdOrderByUsernameAsc(realmBId)).isEmpty();
	}

	@Test
	void rejectsUserForNonExistentRealm() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);

		assertThatThrownBy(() -> userRepository.save(
				User.create(UUID.randomUUID(), "alice", "alice@unknown.com", "Alice", "Unknown", now)))
				.isInstanceOf(DataIntegrityViolationException.class);
	}

}
