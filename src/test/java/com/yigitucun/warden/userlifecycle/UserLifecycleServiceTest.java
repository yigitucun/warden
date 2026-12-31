package com.yigitucun.warden.userlifecycle;

import java.time.Instant;
import java.util.UUID;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.mfa.application.TrustedDeviceService;
import com.yigitucun.warden.session.application.UserSessionService;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import com.yigitucun.warden.userlifecycle.application.UserLifecycleService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserLifecycleServiceTest {

	@Mock
	private UserService userService;

	@Mock
	private UserSessionService userSessionService;

	@Mock
	private TrustedDeviceService trustedDeviceService;

	@Mock
	private CredentialService credentialService;

	private UserLifecycleService service;
	private UUID realmId;
	private UUID userId;
	private User user;

	@BeforeEach
	void setUp() {
		this.service = new UserLifecycleService(
				this.userService,
				this.userSessionService,
				this.trustedDeviceService,
				this.credentialService,
				null
		);
		this.realmId = UUID.randomUUID();
		this.userId = UUID.randomUUID();
		Instant now = Instant.parse("2026-12-31T12:00:00Z");
		this.user = new User(
				this.userId, this.realmId, "alice", "alice@acme.test",
				"Alice", "Smith", true, true, 0, null, now, now
		);
	}

	@Test
	void deleteUserExecutesCanonicalOrderedCleanupSequence() {
		when(this.userSessionService.revokeAllUserSessions(this.realmId, this.userId)).thenReturn(2);

		int revoked = this.service.deleteUser(this.realmId, this.userId);

		assertThat(revoked).isEqualTo(2);
		InOrder order = inOrder(
				this.userSessionService,
				this.trustedDeviceService,
				this.credentialService,
				this.userService
		);
		order.verify(this.userSessionService).revokeAllUserSessions(this.realmId, this.userId);
		order.verify(this.trustedDeviceService).revokeAllDevices(this.realmId, this.userId);
		order.verify(this.credentialService).deleteAllForUser(this.realmId, this.userId);
		order.verify(this.userService).delete(this.realmId, this.userId);
	}

	@Test
	void createUserWithOptionalPasswordHashesBeforeCreatingUserSoHashingFailureNeverCreatesOrphan() {
		when(this.credentialService.encodeValidatedPassword(this.realmId, "SecretPass123!"))
				.thenThrow(new IllegalStateException("Password hashing overloaded"));

		assertThatThrownBy(() -> this.service.createUserWithOptionalPassword(
				this.realmId, "alice", "alice@acme.test", "Alice", "Smith", "SecretPass123!", null))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("overloaded");

		verify(this.userService, never()).create(any(), any(), any(), any(), any());
		verify(this.credentialService, never()).setEncodedPassword(any(), any(), any());
	}

	@Test
	void resetPasswordByAdminRevokesBothSessionsAndTrustedDevices() {
		when(this.userService.getById(this.realmId, this.userId)).thenReturn(this.user);
		when(this.credentialService.encodeValidatedPassword(this.realmId, "NewStrongPass123!"))
				.thenReturn("$argon2id$hash");

		this.service.resetPasswordByAdmin(this.realmId, this.userId, "NewStrongPass123!");

		InOrder order = inOrder(this.credentialService, this.userSessionService, this.trustedDeviceService);
		order.verify(this.credentialService).encodeValidatedPassword(this.realmId, "NewStrongPass123!");
		order.verify(this.credentialService).setEncodedPassword(this.realmId, this.userId, "$argon2id$hash");
		order.verify(this.userSessionService).revokeAllUserSessions(this.realmId, this.userId);
		order.verify(this.trustedDeviceService).revokeAllDevices(this.realmId, this.userId);
	}

}
