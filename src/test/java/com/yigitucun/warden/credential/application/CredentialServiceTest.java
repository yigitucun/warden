package com.yigitucun.warden.credential.application;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.credential.domain.Credential;
import com.yigitucun.warden.credential.domain.CredentialType;
import com.yigitucun.warden.credential.infrastructure.CredentialRepository;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CredentialServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-01-15T10:00:00Z");
	private static final Instant LATER = Instant.parse("2026-01-15T12:00:00Z");
	private static final UUID REALM_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
	private static final UUID USER_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");

	@Mock
	private CredentialRepository credentialRepository;

	@Mock
	private UserService userService;

	@Mock
	private RealmService realmService;

	@Mock
	private PasswordEncoder passwordEncoder;

	private CredentialService credentialService;

	@BeforeEach
	void setUp() {
		lenient().when(realmService.getById(REALM_ID))
				.thenReturn(new Realm(REALM_ID, "acme", "Acme", true, FIXED_NOW, FIXED_NOW));
		credentialService = new CredentialService(
				credentialRepository,
				userService,
				realmService,
				passwordEncoder,
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC)
		);
	}

	@Test
	void createsNewPasswordCredentialWithEncodedHash() {
		UUID credentialId = UUID.randomUUID();
		User user = new User(USER_ID, REALM_ID, "alice", "alice@acme.com", null, null, true, false, FIXED_NOW, FIXED_NOW);
		when(userService.getById(REALM_ID, USER_ID)).thenReturn(user);
		when(passwordEncoder.encode("correct-horse-battery")).thenReturn("$argon2id$hashed");
		when(credentialRepository.findByRealmIdAndUserIdAndType(REALM_ID, USER_ID, CredentialType.PASSWORD))
				.thenReturn(Optional.empty());
		when(credentialRepository.save(any(Credential.class))).thenAnswer(inv -> {
			Credential c = inv.getArgument(0);
			return new Credential(credentialId, c.realmId(), c.userId(), c.type(), c.secretHash(), c.createdAt(), c.updatedAt());
		});

		Credential saved = credentialService.setPassword(REALM_ID, USER_ID, "correct-horse-battery");

		assertThat(saved.id()).isEqualTo(credentialId);
		assertThat(saved.realmId()).isEqualTo(REALM_ID);
		assertThat(saved.userId()).isEqualTo(USER_ID);
		assertThat(saved.type()).isEqualTo(CredentialType.PASSWORD);
		assertThat(saved.secretHash()).isEqualTo("$argon2id$hashed");
		assertThat(saved.createdAt()).isEqualTo(FIXED_NOW);
		assertThat(saved.updatedAt()).isEqualTo(FIXED_NOW);
		assertThat(saved.toString()).doesNotContain("$argon2id$hashed").contains("[REDACTED]");
	}

	@Test
	void updatesExistingPasswordCredentialPreservingIdAndCreatedAt() {
		CredentialService laterService = new CredentialService(
				credentialRepository,
				userService,
				realmService,
				passwordEncoder,
				Clock.fixed(LATER, ZoneOffset.UTC)
		);
		UUID credentialId = UUID.randomUUID();
		User user = new User(USER_ID, REALM_ID, "alice", null, null, null, true, false, FIXED_NOW, FIXED_NOW);
		Credential existing = new Credential(credentialId, REALM_ID, USER_ID, CredentialType.PASSWORD, "$argon2id$old", FIXED_NOW, FIXED_NOW);
		when(userService.getById(REALM_ID, USER_ID)).thenReturn(user);
		when(passwordEncoder.encode("new-secure-password")).thenReturn("$argon2id$new");
		when(credentialRepository.findByRealmIdAndUserIdAndType(REALM_ID, USER_ID, CredentialType.PASSWORD))
				.thenReturn(Optional.of(existing));
		when(credentialRepository.save(any(Credential.class))).thenAnswer(inv -> inv.getArgument(0));

		Credential updated = laterService.setPassword(REALM_ID, USER_ID, "new-secure-password");

		assertThat(updated.id()).isEqualTo(credentialId);
		assertThat(updated.secretHash()).isEqualTo("$argon2id$new");
		assertThat(updated.createdAt()).isEqualTo(FIXED_NOW);
		assertThat(updated.updatedAt()).isEqualTo(LATER);
	}

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = { "       ", "        ", "short", "1234567" })
	void rejectsBlankOrShortPasswordsWithoutEncodingOrSaving(String invalidPassword) {
		assertThatThrownBy(() -> credentialService.setPassword(REALM_ID, USER_ID, invalidPassword))
				.isInstanceOf(IllegalArgumentException.class)
				.satisfies(ex -> {
					if (invalidPassword != null && !invalidPassword.isBlank()) {
						assertThat(ex.getMessage()).doesNotContain(invalidPassword);
					}
				});

		verify(userService, never()).getById(any(), any());
		verify(passwordEncoder, never()).encode(any());
		verify(credentialRepository, never()).save(any());
	}

	@Test
	void rejectsPasswordExceedingMaxLength() {
		String tooLong = "a".repeat(CredentialService.MAX_PASSWORD_LENGTH + 1);

		assertThatThrownBy(() -> credentialService.setPassword(REALM_ID, USER_ID, tooLong))
				.isInstanceOf(IllegalArgumentException.class)
				.satisfies(ex -> assertThat(ex.getMessage()).doesNotContain(tooLong));

		verify(passwordEncoder, never()).encode(any());
		verify(credentialRepository, never()).save(any());
	}

	@Test
	void enforcesRealmPasswordComplexityPolicy() {
		Realm strictRealm = new Realm(
				REALM_ID, "acme", "Acme", true,
				12, true, true, true, true,
				true, 5, 900,
				FIXED_NOW, FIXED_NOW
		);
		when(realmService.getById(REALM_ID)).thenReturn(strictRealm);

		assertThatThrownBy(() -> credentialService.setPassword(REALM_ID, USER_ID, "weakpass"))
				.isInstanceOf(PasswordPolicyViolationException.class)
				.satisfies(ex -> {
					PasswordPolicyViolationException violation = (PasswordPolicyViolationException) ex;
					assertThat(violation.getMinLength()).isEqualTo(12);
					assertThat(violation.getViolations()).containsExactlyInAnyOrder(
							PasswordPolicyViolationException.Violation.TOO_SHORT,
							PasswordPolicyViolationException.Violation.MISSING_UPPERCASE,
							PasswordPolicyViolationException.Violation.MISSING_DIGIT,
							PasswordPolicyViolationException.Violation.MISSING_SPECIAL
					);
				});

		verify(passwordEncoder, never()).encode(any());
		verify(credentialRepository, never()).save(any());
	}

	@Test
	void rejectsSetPasswordWhenUserNotFoundInRealm() {
		when(userService.getById(REALM_ID, USER_ID)).thenThrow(new UserNotFoundException("User not found: " + USER_ID));

		assertThatThrownBy(() -> credentialService.setPassword(REALM_ID, USER_ID, "valid-password"))
				.isInstanceOf(UserNotFoundException.class);

		verify(passwordEncoder, never()).encode(any());
		verify(credentialRepository, never()).save(any());
	}

	@Test
	void verifiesPasswordUsingPasswordEncoderMatches() {
		Credential stored = new Credential(UUID.randomUUID(), REALM_ID, USER_ID, CredentialType.PASSWORD, "$argon2id$hash", FIXED_NOW, FIXED_NOW);
		when(credentialRepository.findByRealmIdAndUserIdAndType(REALM_ID, USER_ID, CredentialType.PASSWORD))
				.thenReturn(Optional.of(stored));
		when(passwordEncoder.matches("correct-password", "$argon2id$hash")).thenReturn(true);
		when(passwordEncoder.matches("wrong-password", "$argon2id$hash")).thenReturn(false);

		assertThat(credentialService.verifyPassword(REALM_ID, USER_ID, "correct-password")).isTrue();
		assertThat(credentialService.verifyPassword(REALM_ID, USER_ID, "wrong-password")).isFalse();
	}

	@Test
	void verifyPasswordReturnsFalseWhenCredentialMissingOrInputsEmpty() {
		when(credentialRepository.findByRealmIdAndUserIdAndType(REALM_ID, USER_ID, CredentialType.PASSWORD))
				.thenReturn(Optional.empty());

		assertThat(credentialService.verifyPassword(REALM_ID, USER_ID, "any-password")).isFalse();
		assertThat(credentialService.verifyPassword(REALM_ID, null, "any-password")).isFalse();
		assertThat(credentialService.verifyPassword(REALM_ID, USER_ID, null)).isFalse();
		assertThat(credentialService.verifyPassword(REALM_ID, USER_ID, "")).isFalse();
		verify(passwordEncoder, never()).matches(any(), any());
	}

	@Test
	void checksHasPasswordAndDeletesCredentialsWithinRealm() {
		when(credentialRepository.existsByRealmIdAndUserIdAndType(REALM_ID, USER_ID, CredentialType.PASSWORD))
				.thenReturn(true);

		assertThat(credentialService.hasPassword(REALM_ID, USER_ID)).isTrue();
		assertThat(credentialService.hasPassword(REALM_ID, null)).isFalse();

		credentialService.deletePassword(REALM_ID, USER_ID);
		verify(credentialRepository).deleteByRealmIdAndUserIdAndType(REALM_ID, USER_ID, CredentialType.PASSWORD);

		credentialService.deleteAllForUser(REALM_ID, USER_ID);
		verify(credentialRepository).deleteAllByRealmIdAndUserId(REALM_ID, USER_ID);
	}

	@Test
	void rejectsNullRequiredArguments() {
		assertThatThrownBy(() -> credentialService.setPassword(null, USER_ID, "valid-password"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> credentialService.setPassword(REALM_ID, null, "valid-password"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> credentialService.verifyPassword(null, USER_ID, "valid-password"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> credentialService.hasPassword(null, USER_ID))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> credentialService.deletePassword(null, USER_ID))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> credentialService.deletePassword(REALM_ID, null))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> credentialService.deleteByType(REALM_ID, USER_ID, null))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> credentialService.deleteAllForUser(null, USER_ID))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> credentialService.deleteAllForUser(REALM_ID, null))
				.isInstanceOf(IllegalArgumentException.class);
	}

}
