package com.yigitucun.warden.credential.application;

import java.util.UUID;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.credential.domain.Credential;
import com.yigitucun.warden.credential.domain.CredentialType;
import com.yigitucun.warden.credential.infrastructure.CredentialRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CredentialServiceIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private CredentialService credentialService;

	@Autowired
	private CredentialRepository credentialRepository;

	@Autowired
	private UserService userService;

	@Autowired
	private RealmService realmService;

	@Autowired
	private PasswordEncoder passwordEncoder;

	private UUID realmAId;
	private UUID realmBId;
	private User realmAUser;

	@BeforeEach
	void setUp() {
		realmAId = realmService.create("acme", "Acme Corp").id();
		realmBId = realmService.create("globex", "Globex Corp").id();
		realmAUser = userService.create(realmAId, "alice", "alice@acme.com", "Alice", "Smith");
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
	void usesDelegatingArgon2PasswordEncoderWithLegacyHashCompatibility() {
		assertThat(passwordEncoder).isInstanceOf(DelegatingPasswordEncoder.class);
		String encoded = passwordEncoder.encode("TestPassword1!");
		assertThat(encoded).startsWith("{argon2}$argon2id$");
		assertThat(passwordEncoder.matches("TestPassword1!", encoded)).isTrue();

		// Legacy unprefixed $argon2id$ hashes created prior to v0.6.0 remain verifiable
		String legacyHash = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8().encode("LegacyPass1!");
		assertThat(legacyHash).startsWith("$argon2id$");
		assertThat(passwordEncoder.matches("LegacyPass1!", legacyHash)).isTrue();
		assertThat(passwordEncoder.matches("WrongPass1!", legacyHash)).isFalse();
	}

	@Test
	void supportsFullPasswordLifecycleWithArgon2Hashing() {
		assertThat(credentialService.hasPassword(realmAId, realmAUser.id())).isFalse();
		assertThat(credentialService.verifyPassword(realmAId, realmAUser.id(), "InitialSecret1!")).isFalse();

		Credential created = credentialService.setPassword(realmAId, realmAUser.id(), "InitialSecret1!");
		assertThat(created.id()).isNotNull();
		assertThat(created.type()).isEqualTo(CredentialType.PASSWORD);
		assertThat(created.secretHash()).startsWith("{argon2}$argon2id$");
		assertThat(created.secretHash()).doesNotContain("InitialSecret1!");

		assertThat(credentialService.hasPassword(realmAId, realmAUser.id())).isTrue();
		assertThat(credentialService.verifyPassword(realmAId, realmAUser.id(), "InitialSecret1!")).isTrue();
		assertThat(credentialService.verifyPassword(realmAId, realmAUser.id(), "WrongSecret1!")).isFalse();

		Credential updated = credentialService.setPassword(realmAId, realmAUser.id(), "RotatedSecret2!");
		assertThat(updated.id()).isEqualTo(created.id());
		assertThat(updated.createdAt()).isEqualTo(created.createdAt());
		assertThat(updated.secretHash()).startsWith("{argon2}$argon2id$");
		assertThat(updated.secretHash()).isNotEqualTo(created.secretHash());

		assertThat(credentialService.verifyPassword(realmAId, realmAUser.id(), "InitialSecret1!")).isFalse();
		assertThat(credentialService.verifyPassword(realmAId, realmAUser.id(), "RotatedSecret2!")).isTrue();

		credentialService.deletePassword(realmAId, realmAUser.id());
		assertThat(credentialService.hasPassword(realmAId, realmAUser.id())).isFalse();
		assertThat(credentialService.verifyPassword(realmAId, realmAUser.id(), "RotatedSecret2!")).isFalse();
	}

	@Test
	void cascadesCredentialDeletionWhenUserIsDeleted() {
		credentialService.setPassword(realmAId, realmAUser.id(), "CascadeSecret1!");
		assertThat(credentialService.hasPassword(realmAId, realmAUser.id())).isTrue();

		userService.delete(realmAId, realmAUser.id());

		assertThat(credentialService.hasPassword(realmAId, realmAUser.id())).isFalse();
		assertThat(credentialService.verifyPassword(realmAId, realmAUser.id(), "CascadeSecret1!")).isFalse();
	}

	@Test
	void enforcesCrossRealmIsolationForCredentials() {
		credentialService.setPassword(realmAId, realmAUser.id(), "RealmASecret1!");

		assertThatThrownBy(() -> credentialService.setPassword(realmBId, realmAUser.id(), "CrossRealmHack1!"))
				.isInstanceOf(UserNotFoundException.class);
		assertThat(credentialService.hasPassword(realmBId, realmAUser.id())).isFalse();
		assertThat(credentialService.verifyPassword(realmBId, realmAUser.id(), "RealmASecret1!")).isFalse();

		credentialService.deletePassword(realmBId, realmAUser.id());
		credentialService.deleteAllForUser(realmBId, realmAUser.id());

		assertThat(credentialService.hasPassword(realmAId, realmAUser.id())).isTrue();
		assertThat(credentialService.verifyPassword(realmAId, realmAUser.id(), "RealmASecret1!")).isTrue();
	}

}
