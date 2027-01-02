package com.yigitucun.warden.mfa.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.jwk.application.KeyEncryptionService;
import com.yigitucun.warden.mfa.domain.UserTotpCredential;
import com.yigitucun.warden.mfa.infrastructure.UserRecoveryCodeRepository;
import com.yigitucun.warden.mfa.infrastructure.UserTotpCredentialRepository;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TotpMfaServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2027-01-02T12:00:00Z");

	@Mock
	private UserTotpCredentialRepository totpRepository;

	@Mock
	private UserRecoveryCodeRepository recoveryCodeRepository;

	@Mock
	private TotpService totpService;

	@Mock
	private KeyEncryptionService keyEncryptionService;

	@Mock
	private UserService userService;

	private TotpMfaService service;
	private UUID realmId;
	private UUID userId;

	@BeforeEach
	void setUp() {
		this.service = new TotpMfaService(
				this.totpRepository,
				this.recoveryCodeRepository,
				this.totpService,
				this.keyEncryptionService,
				this.userService,
				new SecureRandom(),
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC)
		);
		this.realmId = UUID.randomUUID();
		this.userId = UUID.randomUUID();
	}

	@Test
	void regenerateRecoveryCodesReplacesOldCodesWithTenFreshUniqueHashes() {
		when(this.userService.getById(this.realmId, this.userId)).thenReturn(mock(User.class));
		when(this.totpRepository.findByRealmIdAndUserId(this.realmId, this.userId))
				.thenReturn(Optional.of(new UserTotpCredential(
						this.userId, this.realmId, "v2:k1:encrypted", true, 123L, FIXED_NOW, FIXED_NOW)));

		List<String> newCodes = this.service.regenerateRecoveryCodes(this.realmId, this.userId);

		assertThat(newCodes)
				.hasSize(TotpMfaService.RECOVERY_CODE_COUNT)
				.allMatch(code -> code.matches("^[A-Z2-9]{4}-[A-Z2-9]{4}$"));
		assertThat(new HashSet<>(newCodes)).hasSize(TotpMfaService.RECOVERY_CODE_COUNT);

		@SuppressWarnings("unchecked")
		ArgumentCaptor<List<String>> hashesCaptor = ArgumentCaptor.forClass(List.class);
		verify(this.recoveryCodeRepository).replaceCodesForUser(
				eq(this.realmId), eq(this.userId), hashesCaptor.capture(), eq(FIXED_NOW));

		List<String> expectedHashes = newCodes.stream()
				.map(TotpMfaService::hashRecoveryCode)
				.toList();
		assertThat(hashesCaptor.getValue())
				.containsExactlyElementsOf(expectedHashes)
				.doesNotContainAnyElementsOf(newCodes);
	}

	@Test
	void regenerateRecoveryCodesRejectsWhenTotpMissingOrPending() {
		when(this.userService.getById(this.realmId, this.userId)).thenReturn(mock(User.class));
		when(this.totpRepository.findByRealmIdAndUserId(this.realmId, this.userId))
				.thenReturn(Optional.empty());

		assertThatThrownBy(() -> this.service.regenerateRecoveryCodes(this.realmId, this.userId))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("TOTP MFA is not enabled");

		when(this.totpRepository.findByRealmIdAndUserId(this.realmId, this.userId))
				.thenReturn(Optional.of(new UserTotpCredential(
						this.userId, this.realmId, "v2:k1:encrypted", false, null, FIXED_NOW, null)));

		assertThatThrownBy(() -> this.service.regenerateRecoveryCodes(this.realmId, this.userId))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("TOTP MFA is not enabled");

		verify(this.recoveryCodeRepository, never()).replaceCodesForUser(any(), any(), anyList(), any());
	}

	@Test
	void regenerateRecoveryCodesEnforcesRealmIsolation() {
		UUID otherRealmId = UUID.randomUUID();
		when(this.userService.getById(otherRealmId, this.userId))
				.thenThrow(new IllegalArgumentException("User not found in realm"));

		assertThatThrownBy(() -> this.service.regenerateRecoveryCodes(otherRealmId, this.userId))
				.isInstanceOf(IllegalArgumentException.class);

		verify(this.totpRepository, never()).findByRealmIdAndUserId(any(), any());
		verify(this.recoveryCodeRepository, never()).replaceCodesForUser(any(), any(), anyList(), any());
	}

}
