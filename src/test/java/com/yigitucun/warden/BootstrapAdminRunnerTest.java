package com.yigitucun.warden;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.credential.application.CredentialService;
import com.yigitucun.warden.credential.application.PasswordPolicyViolationException;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.role.application.RoleService;
import com.yigitucun.warden.role.domain.Role;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class BootstrapAdminRunnerTest {

	private final RealmService realmService = mock(RealmService.class);
	private final UserService userService = mock(UserService.class);
	private final CredentialService credentialService = mock(CredentialService.class);
	private final RoleService roleService = mock(RoleService.class);

	private final Realm masterRealm = Realm.create(Realm.MASTER_NAME, "Master", Instant.now());
	private final UUID masterRealmId = UUID.randomUUID();
	private final Realm persistedMasterRealm = new Realm(
			masterRealmId,
			masterRealm.name(),
			masterRealm.displayName(),
			true,
			masterRealm.passwordMinLength(),
			masterRealm.passwordRequireUppercase(),
			masterRealm.passwordRequireLowercase(),
			masterRealm.passwordRequireDigit(),
			masterRealm.passwordRequireSpecial(),
			masterRealm.bruteForceEnabled(),
			masterRealm.maxLoginFailures(),
			masterRealm.lockoutDurationSeconds(),
			masterRealm.mfaRequired(),
			masterRealm.registrationEnabled(),
			masterRealm.emailVerificationRequired(),
			masterRealm.passwordResetEnabled(),
			masterRealm.createdAt(),
			masterRealm.updatedAt()
	);
	private final Role adminRole = new Role(
			UUID.randomUUID(),
			masterRealmId,
			Role.ADMIN_ROLE_NAME,
			"System administrator role",
			Instant.now()
	);

	@Test
	void doesNothingWhenAdminAlreadyExistsInMasterRealm() {
		when(realmService.findByName(Realm.MASTER_NAME)).thenReturn(Optional.of(persistedMasterRealm));
		when(roleService.getOrCreate(masterRealmId, Role.ADMIN_ROLE_NAME, "System administrator role"))
				.thenReturn(adminRole);
		when(roleService.hasAnyUserWithRole(masterRealmId, adminRole.id())).thenReturn(true);

		BootstrapAdminRunner runner = new BootstrapAdminRunner(
				realmService, userService, credentialService, roleService, "admin", "secret123"
		);
		runner.run(new DefaultApplicationArguments());

		verify(userService, never()).create(any(), any(), any(), any(), any());
		verify(credentialService, never()).setPassword(any(), any(), any());
		verify(roleService, never()).assignRoleToUser(any(), any(), any());
	}

	@Test
	void doesNotCreateAdminWhenPasswordIsBlank() {
		when(realmService.findByName(Realm.MASTER_NAME)).thenReturn(Optional.of(persistedMasterRealm));
		when(roleService.getOrCreate(masterRealmId, Role.ADMIN_ROLE_NAME, "System administrator role"))
				.thenReturn(adminRole);
		when(roleService.hasAnyUserWithRole(masterRealmId, adminRole.id())).thenReturn(false);

		BootstrapAdminRunner runner = new BootstrapAdminRunner(
				realmService, userService, credentialService, roleService, "admin", ""
		);
		runner.run(new DefaultApplicationArguments());

		verify(userService, never()).create(any(), any(), any(), any(), any());
		verify(credentialService, never()).setPassword(any(), any(), any());
		verify(roleService, never()).assignRoleToUser(any(), any(), any());
	}

	@Test
	void createsAdminUserWhenNoAdminExistsAndPasswordIsConfigured() {
		User createdAdmin = new User(
				UUID.randomUUID(),
				masterRealmId,
				"superadmin",
				"superadmin@warden.local",
				"Admin",
				"User",
				true,
				false,
				0,
				null,
				Instant.now(),
				Instant.now()
		);
		when(realmService.findByName(Realm.MASTER_NAME)).thenReturn(Optional.empty());
		when(realmService.create(Realm.MASTER_NAME, "Master")).thenReturn(persistedMasterRealm);
		when(roleService.getOrCreate(masterRealmId, Role.ADMIN_ROLE_NAME, "System administrator role"))
				.thenReturn(adminRole);
		when(roleService.hasAnyUserWithRole(masterRealmId, adminRole.id())).thenReturn(false);
		when(userService.findByUsername(masterRealmId, "superadmin")).thenReturn(Optional.empty());
		when(userService.create(masterRealmId, "superadmin", "superadmin@warden.local", "Admin", "User"))
				.thenReturn(createdAdmin);

		BootstrapAdminRunner runner = new BootstrapAdminRunner(
				realmService, userService, credentialService, roleService, "superadmin", "Str0ngPass!"
		);
		runner.run(new DefaultApplicationArguments());

		verify(credentialService).setPassword(eq(masterRealmId), eq(createdAdmin.id()), eq("Str0ngPass!"));
		verify(roleService).assignRoleToUser(eq(masterRealmId), eq(createdAdmin.id()), eq(adminRole.id()));
	}

	@Test
	void doesNotCreateUserWhenPasswordFailsPolicyValidation() {
		when(realmService.findByName(Realm.MASTER_NAME)).thenReturn(Optional.of(persistedMasterRealm));
		when(roleService.getOrCreate(masterRealmId, Role.ADMIN_ROLE_NAME, "System administrator role"))
				.thenReturn(adminRole);
		when(roleService.hasAnyUserWithRole(masterRealmId, adminRole.id())).thenReturn(false);
		doThrow(new PasswordPolicyViolationException(
				java.util.List.of(PasswordPolicyViolationException.Violation.TOO_SHORT),
				8
		)).when(credentialService).validatePassword(masterRealmId, "short");

		BootstrapAdminRunner runner = new BootstrapAdminRunner(
				realmService, userService, credentialService, roleService, "admin", "short"
		);

		assertThatThrownBy(() -> runner.run(new DefaultApplicationArguments()))
				.isInstanceOf(PasswordPolicyViolationException.class);

		verify(userService, never()).create(any(), any(), any(), any(), any());
		verify(credentialService, never()).setPassword(any(), any(), any());
		verify(roleService, never()).assignRoleToUser(any(), any(), any());
	}

}
