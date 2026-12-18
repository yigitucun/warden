package com.yigitucun.warden.user.application;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.user.infrastructure.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DuplicateKeyException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-01-15T10:00:00Z");
	private static final Instant LATER = Instant.parse("2026-01-15T12:00:00Z");
	private static final UUID REALM_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");

	@Mock
	private UserRepository userRepository;

	private UserService userService;

	@BeforeEach
	void setUp() {
		userService = new UserService(userRepository, Clock.fixed(FIXED_NOW, ZoneOffset.UTC));
	}

	@Test
	void createsUserWithNormalizedFields() {
		UUID id = UUID.randomUUID();
		when(userRepository.existsByRealmIdAndUsername(REALM_ID, "Alice.Smith_1-2")).thenReturn(false);
		when(userRepository.existsByRealmIdAndEmail(REALM_ID, "alice.info@acme.com")).thenReturn(false);
		when(userRepository.save(any(User.class))).thenAnswer(inv -> {
			User u = inv.getArgument(0);
			return new User(id, u.realmId(), u.username(), u.email(), u.firstName(), u.lastName(),
					u.enabled(), u.emailVerified(), u.createdAt(), u.updatedAt());
		});

		User created = userService.create(REALM_ID, "  Alice.Smith_1-2  ", "  ALICE.INFO@ACME.COM ", "  Alice ", " Smith  ");

		assertThat(created.id()).isEqualTo(id);
		assertThat(created.realmId()).isEqualTo(REALM_ID);
		assertThat(created.username()).isEqualTo("Alice.Smith_1-2");
		assertThat(created.email()).isEqualTo("alice.info@acme.com");
		assertThat(created.firstName()).isEqualTo("Alice");
		assertThat(created.lastName()).isEqualTo("Smith");
		assertThat(created.enabled()).isTrue();
		assertThat(created.emailVerified()).isFalse();
		assertThat(created.createdAt()).isEqualTo(FIXED_NOW);
		assertThat(created.updatedAt()).isEqualTo(FIXED_NOW);
	}

	@Test
	void createsUserWithBlankOptionalFieldsAsNull() {
		UUID id = UUID.randomUUID();
		when(userRepository.existsByRealmIdAndUsername(REALM_ID, "a")).thenReturn(false);
		when(userRepository.save(any(User.class))).thenAnswer(inv -> {
			User u = inv.getArgument(0);
			return new User(id, u.realmId(), u.username(), u.email(), u.firstName(), u.lastName(),
					u.enabled(), u.emailVerified(), u.createdAt(), u.updatedAt());
		});

		User created = userService.create(REALM_ID, "a", "   ", "", null);

		assertThat(created.username()).isEqualTo("a");
		assertThat(created.email()).isNull();
		assertThat(created.firstName()).isNull();
		assertThat(created.lastName()).isNull();
		verify(userRepository, never()).existsByRealmIdAndEmail(any(), any());
	}

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = { "   ", "-alice", "alice-", ".alice", "alice.", "_alice", "alice_", "alice smith", "alice/bob", "alice@acme.com" })
	void rejectsInvalidUsernames(String invalidUsername) {
		assertThatThrownBy(() -> userService.create(REALM_ID, invalidUsername, "alice@acme.com", null, null))
				.isInstanceOf(IllegalArgumentException.class);
		verify(userRepository, never()).save(any());
	}

	@Test
	void rejectsUsernameExceedingMaxLength() {
		String tooLong = "a".repeat(65);
		assertThatThrownBy(() -> userService.create(REALM_ID, tooLong, null, null, null))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@ParameterizedTest
	@ValueSource(strings = { "invalid", "alice@", "@acme.com", "alice@acme", "alice @acme.com", "a@b@c.com", "alice@acme." })
	void rejectsInvalidEmails(String invalidEmail) {
		assertThatThrownBy(() -> userService.create(REALM_ID, "alice", invalidEmail, null, null))
				.isInstanceOf(IllegalArgumentException.class);
		verify(userRepository, never()).save(any());
	}

	@Test
	void rejectsEmailExceedingMaxLength() {
		String tooLong = "a".repeat(246) + "@acme.com";
		assertThatThrownBy(() -> userService.create(REALM_ID, "alice", tooLong, null, null))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void rejectsDuplicateUsernameInSameRealm() {
		when(userRepository.existsByRealmIdAndUsername(REALM_ID, "alice")).thenReturn(true);

		assertThatThrownBy(() -> userService.create(REALM_ID, "alice", "alice@acme.com", null, null))
				.isInstanceOf(UserAlreadyExistsException.class)
				.hasMessageContaining("username");
		verify(userRepository, never()).save(any());
	}

	@Test
	void rejectsDuplicateEmailInSameRealm() {
		when(userRepository.existsByRealmIdAndUsername(REALM_ID, "alice")).thenReturn(false);
		when(userRepository.existsByRealmIdAndEmail(REALM_ID, "alice@acme.com")).thenReturn(true);

		assertThatThrownBy(() -> userService.create(REALM_ID, "alice", "ALICE@ACME.COM", null, null))
				.isInstanceOf(UserAlreadyExistsException.class)
				.hasMessageContaining("email");
		verify(userRepository, never()).save(any());
	}

	@Test
	void mapsDuplicateKeyExceptionOnCreateToAlreadyExists() {
		when(userRepository.existsByRealmIdAndUsername(REALM_ID, "alice")).thenReturn(false);
		when(userRepository.save(any(User.class))).thenThrow(new DuplicateKeyException("duplicate"));

		assertThatThrownBy(() -> userService.create(REALM_ID, "alice", null, null, null))
				.isInstanceOf(UserAlreadyExistsException.class);
	}

	@Test
	void updatesProfileAndResetsEmailVerifiedWhenEmailChanges() {
		UserService laterService = new UserService(userRepository, Clock.fixed(LATER, ZoneOffset.UTC));
		UUID id = UUID.randomUUID();
		User existing = new User(id, REALM_ID, "alice", "alice@acme.com", "Alice", "Old", true, true, FIXED_NOW, FIXED_NOW);
		when(userRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(existing));
		when(userRepository.existsByRealmIdAndEmail(REALM_ID, "new@acme.com")).thenReturn(false);
		when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

		User updated = laterService.updateProfile(REALM_ID, id, "  NEW@ACME.COM ", " Alice ", " New ");

		assertThat(updated.email()).isEqualTo("new@acme.com");
		assertThat(updated.firstName()).isEqualTo("Alice");
		assertThat(updated.lastName()).isEqualTo("New");
		assertThat(updated.emailVerified()).isFalse();
		assertThat(updated.createdAt()).isEqualTo(FIXED_NOW);
		assertThat(updated.updatedAt()).isEqualTo(LATER);
	}

	@Test
	void updatesProfileAndPreservesEmailVerifiedWhenEmailUnchanged() {
		UUID id = UUID.randomUUID();
		User existing = new User(id, REALM_ID, "alice", "alice@acme.com", "Alice", "Old", true, true, FIXED_NOW, FIXED_NOW);
		when(userRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(existing));
		when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

		User updated = userService.updateProfile(REALM_ID, id, "  ALICE@ACME.COM ", "Alice", "New");

		assertThat(updated.email()).isEqualTo("alice@acme.com");
		assertThat(updated.emailVerified()).isTrue();
		verify(userRepository, never()).existsByRealmIdAndEmail(any(), any());
	}

	@Test
	void clearsEmailAndResetsEmailVerifiedOnUpdateProfile() {
		UUID id = UUID.randomUUID();
		User existing = new User(id, REALM_ID, "alice", "alice@acme.com", "Alice", "Smith", true, true, FIXED_NOW, FIXED_NOW);
		when(userRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(existing));
		when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));

		User updated = userService.updateProfile(REALM_ID, id, "   ", "Alice", "Smith");

		assertThat(updated.email()).isNull();
		assertThat(updated.emailVerified()).isFalse();
		verify(userRepository, never()).existsByRealmIdAndEmail(any(), any());
	}

	@Test
	void rejectsDuplicateEmailOnUpdateProfile() {
		UUID id = UUID.randomUUID();
		User existing = new User(id, REALM_ID, "alice", "alice@acme.com", "Alice", "Smith", true, false, FIXED_NOW, FIXED_NOW);
		when(userRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(existing));
		when(userRepository.existsByRealmIdAndEmail(REALM_ID, "taken@acme.com")).thenReturn(true);

		assertThatThrownBy(() -> userService.updateProfile(REALM_ID, id, "taken@acme.com", "Alice", "Smith"))
				.isInstanceOf(UserAlreadyExistsException.class);
		verify(userRepository, never()).save(any());
	}

	@Test
	void mapsDuplicateKeyExceptionOnUpdateProfileToAlreadyExists() {
		UUID id = UUID.randomUUID();
		User existing = new User(id, REALM_ID, "alice", "alice@acme.com", "Alice", "Smith", true, false, FIXED_NOW, FIXED_NOW);
		when(userRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(existing));
		when(userRepository.existsByRealmIdAndEmail(REALM_ID, "race@acme.com")).thenReturn(false);
		when(userRepository.save(any(User.class))).thenThrow(new DuplicateKeyException("duplicate"));

		assertThatThrownBy(() -> userService.updateProfile(REALM_ID, id, "race@acme.com", "Alice", "Smith"))
				.isInstanceOf(UserAlreadyExistsException.class);
	}

	@Test
	void togglesEnabledStateAndSkipsSaveWhenUnchanged() {
		UserService laterService = new UserService(userRepository, Clock.fixed(LATER, ZoneOffset.UTC));
		UUID id = UUID.randomUUID();
		User existing = new User(id, REALM_ID, "alice", null, null, null, true, false, FIXED_NOW, FIXED_NOW);
		when(userRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(existing));

		User unchanged = laterService.setEnabled(REALM_ID, id, true);
		assertThat(unchanged).isSameAs(existing);
		verify(userRepository, never()).save(any());

		when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));
		User disabled = laterService.setEnabled(REALM_ID, id, false);
		assertThat(disabled.enabled()).isFalse();
		assertThat(disabled.updatedAt()).isEqualTo(LATER);
	}

	@Test
	void togglesEmailVerifiedStateAndSkipsSaveWhenUnchanged() {
		UserService laterService = new UserService(userRepository, Clock.fixed(LATER, ZoneOffset.UTC));
		UUID id = UUID.randomUUID();
		User existing = new User(id, REALM_ID, "alice", "alice@acme.com", null, null, true, false, FIXED_NOW, FIXED_NOW);
		when(userRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(existing));

		User unchanged = laterService.setEmailVerified(REALM_ID, id, false);
		assertThat(unchanged).isSameAs(existing);
		verify(userRepository, never()).save(any());

		when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));
		User verified = laterService.setEmailVerified(REALM_ID, id, true);
		assertThat(verified.emailVerified()).isTrue();
		assertThat(verified.updatedAt()).isEqualTo(LATER);
	}

	@Test
	void deletesExistingUserInRealm() {
		UUID id = UUID.randomUUID();
		User existing = new User(id, REALM_ID, "alice", null, null, null, true, false, FIXED_NOW, FIXED_NOW);
		when(userRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(existing));

		userService.delete(REALM_ID, id);

		verify(userRepository).deleteByRealmIdAndId(REALM_ID, id);
	}

	@Test
	void throwsNotFoundForMissingUserInRealm() {
		UUID id = UUID.randomUUID();
		when(userRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.empty());

		assertThatThrownBy(() -> userService.getById(REALM_ID, id)).isInstanceOf(UserNotFoundException.class);
		assertThatThrownBy(() -> userService.updateProfile(REALM_ID, id, null, null, null)).isInstanceOf(UserNotFoundException.class);
		assertThatThrownBy(() -> userService.setEnabled(REALM_ID, id, false)).isInstanceOf(UserNotFoundException.class);
		assertThatThrownBy(() -> userService.setEmailVerified(REALM_ID, id, true)).isInstanceOf(UserNotFoundException.class);
		assertThatThrownBy(() -> userService.delete(REALM_ID, id)).isInstanceOf(UserNotFoundException.class);
		verify(userRepository, never()).deleteByRealmIdAndId(any(), any());
	}

	@Test
	void normalizesAndShortCircuitsLookupMethods() {
		UUID id = UUID.randomUUID();
		User alice = new User(id, REALM_ID, "alice", "alice@acme.com", null, null, true, false, FIXED_NOW, FIXED_NOW);
		when(userRepository.findByRealmIdAndId(REALM_ID, id)).thenReturn(Optional.of(alice));
		when(userRepository.findByRealmIdAndUsername(REALM_ID, "alice")).thenReturn(Optional.of(alice));
		when(userRepository.findByRealmIdAndEmail(REALM_ID, "alice@acme.com")).thenReturn(Optional.of(alice));
		when(userRepository.findAllByRealmIdOrderByUsernameAsc(REALM_ID)).thenReturn(List.of(alice));

		assertThat(userService.findById(REALM_ID, id)).contains(alice);
		assertThat(userService.findById(REALM_ID, null)).isEmpty();
		assertThat(userService.findByUsername(REALM_ID, "  alice  ")).contains(alice);
		assertThat(userService.findByUsername(REALM_ID, null)).isEmpty();
		assertThat(userService.findByUsername(REALM_ID, "   ")).isEmpty();
		assertThat(userService.findByEmail(REALM_ID, "  ALICE@ACME.COM  ")).contains(alice);
		assertThat(userService.findByEmail(REALM_ID, null)).isEmpty();
		assertThat(userService.findByEmail(REALM_ID, "   ")).isEmpty();
		assertThat(userService.findAllByRealm(REALM_ID)).containsExactly(alice);
	}

	@Test
	void rejectsNullRealmIdAndNullUserIdWhereRequired() {
		UUID id = UUID.randomUUID();

		assertThatThrownBy(() -> userService.create(null, "alice", null, null, null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.findById(null, id)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.getById(null, id)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.getById(REALM_ID, null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.findByUsername(null, "alice")).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.findByEmail(null, "alice@acme.com")).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.findAllByRealm(null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.updateProfile(null, id, null, null, null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.updateProfile(REALM_ID, null, null, null, null)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.setEnabled(null, id, false)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.setEnabled(REALM_ID, null, false)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.setEmailVerified(null, id, true)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.setEmailVerified(REALM_ID, null, true)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.delete(null, id)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> userService.delete(REALM_ID, null)).isInstanceOf(IllegalArgumentException.class);
	}

}
