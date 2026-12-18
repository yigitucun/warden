package com.yigitucun.warden.credential.infrastructure;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.credential.domain.Credential;
import com.yigitucun.warden.credential.domain.CredentialType;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CredentialRepositoryTest extends AbstractIntegrationTest {

	@Autowired
	private CredentialRepository credentialRepository;

	@Autowired
	private UserService userService;

	@Autowired
	private RealmService realmService;

	private UUID realmAId;
	private UUID realmBId;
	private User realmAUser;
	private User realmBUser;

	@BeforeEach
	void setUp() {
		realmAId = realmService.create("acme", "Acme Corp").id();
		realmBId = realmService.create("globex", "Globex Corp").id();
		realmAUser = userService.create(realmAId, "alice", "alice@acme.com", "Alice", "Smith");
		realmBUser = userService.create(realmBId, "bob", "bob@globex.com", "Bob", "Jones");
	}

	@AfterEach
	void tearDown() {
		credentialRepository.deleteAll();
		userService.findAllByRealm(realmAId).forEach(u -> userService.delete(realmAId, u.id()));
		userService.findAllByRealm(realmBId).forEach(u -> userService.delete(realmBId, u.id()));
		realmService.findAll().stream()
				.filter(realm -> !realm.isMaster())
				.forEach(realm -> realmService.delete(realm.id()));
	}

	@Test
	void savesAndFindsCredentialWithinRealm() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		Credential saved = credentialRepository.save(
				Credential.create(realmAId, realmAUser.id(), CredentialType.PASSWORD, "$argon2id$hash-a", now));

		assertThat(saved.id()).isNotNull();
		assertThat(saved.realmId()).isEqualTo(realmAId);
		assertThat(saved.userId()).isEqualTo(realmAUser.id());
		assertThat(saved.type()).isEqualTo(CredentialType.PASSWORD);
		assertThat(saved.secretHash()).isEqualTo("$argon2id$hash-a");
		assertThat(saved.createdAt()).isEqualTo(now);
		assertThat(saved.updatedAt()).isEqualTo(now);

		assertThat(credentialRepository.findByRealmIdAndUserIdAndType(realmAId, realmAUser.id(), CredentialType.PASSWORD))
				.contains(saved);
		assertThat(credentialRepository.findAllByRealmIdAndUserId(realmAId, realmAUser.id()))
				.containsExactly(saved);
		assertThat(credentialRepository.existsByRealmIdAndUserIdAndType(realmAId, realmAUser.id(), CredentialType.PASSWORD))
				.isTrue();
	}

	@Test
	void rejectsDuplicateCredentialTypeForSameUser() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		credentialRepository.save(
				Credential.create(realmAId, realmAUser.id(), CredentialType.PASSWORD, "$argon2id$hash-1", now));

		assertThatThrownBy(() -> credentialRepository.save(
				Credential.create(realmAId, realmAUser.id(), CredentialType.PASSWORD, "$argon2id$hash-2", now)))
				.isInstanceOf(DuplicateKeyException.class);
	}

	@Test
	void rejectsCrossRealmUserReferenceViaCompositeForeignKey() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);

		assertThatThrownBy(() -> credentialRepository.save(
				Credential.create(realmBId, realmAUser.id(), CredentialType.PASSWORD, "$argon2id$cross-realm", now)))
				.isInstanceOf(DataIntegrityViolationException.class);
	}

	@Test
	void rejectsCredentialForNonExistentUser() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);

		assertThatThrownBy(() -> credentialRepository.save(
				Credential.create(realmAId, UUID.randomUUID(), CredentialType.PASSWORD, "$argon2id$missing-user", now)))
				.isInstanceOf(DataIntegrityViolationException.class);
	}

	@Test
	void cascadesDeleteWhenUserIsDeleted() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		Credential saved = credentialRepository.save(
				Credential.create(realmAId, realmAUser.id(), CredentialType.PASSWORD, "$argon2id$hash-a", now));
		assertThat(credentialRepository.findById(saved.id())).isPresent();

		userService.delete(realmAId, realmAUser.id());

		assertThat(credentialRepository.findById(saved.id())).isEmpty();
		assertThat(credentialRepository.findAllByRealmIdAndUserId(realmAId, realmAUser.id())).isEmpty();
	}

	@Test
	void isolatesCredentialsAcrossRealms() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
		Credential realmACredential = credentialRepository.save(
				Credential.create(realmAId, realmAUser.id(), CredentialType.PASSWORD, "$argon2id$hash-a", now));
		Credential realmBCredential = credentialRepository.save(
				Credential.create(realmBId, realmBUser.id(), CredentialType.PASSWORD, "$argon2id$hash-b", now));

		assertThat(credentialRepository.findByRealmIdAndUserIdAndType(realmBId, realmAUser.id(), CredentialType.PASSWORD))
				.isEmpty();
		assertThat(credentialRepository.findAllByRealmIdAndUserId(realmBId, realmAUser.id()))
				.isEmpty();
		assertThat(credentialRepository.existsByRealmIdAndUserIdAndType(realmBId, realmAUser.id(), CredentialType.PASSWORD))
				.isFalse();

		credentialRepository.deleteByRealmIdAndUserIdAndType(realmBId, realmAUser.id(), CredentialType.PASSWORD);
		assertThat(credentialRepository.findById(realmACredential.id())).contains(realmACredential);
		assertThat(credentialRepository.findById(realmBCredential.id())).contains(realmBCredential);
	}

}
