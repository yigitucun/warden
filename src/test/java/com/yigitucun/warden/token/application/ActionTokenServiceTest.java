package com.yigitucun.warden.token.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.token.domain.ActionTokenType;
import com.yigitucun.warden.token.domain.UserActionToken;
import com.yigitucun.warden.token.infrastructure.UserActionTokenRepository;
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
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ActionTokenServiceTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-06-01T12:00:00Z");
	private static final UUID REALM_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
	private static final UUID USER_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");

	@Mock
	private UserActionTokenRepository repository;

	@Mock
	private UserService userService;

	private ActionTokenService actionTokenService;

	@BeforeEach
	void setUp() {
		actionTokenService = new ActionTokenService(
				repository,
				userService,
				new SecureRandom(),
				Clock.fixed(FIXED_NOW, ZoneOffset.UTC)
		);
	}

	@Test
	void issuesUrlSafeRawTokenAndStoresOnlySha256HashWithCorrectTtl() {
		User user = User.create(REALM_ID, "alice", "alice@acme.test", null, null, FIXED_NOW);
		when(userService.getById(REALM_ID, USER_ID)).thenReturn(user);
		when(repository.save(any(UserActionToken.class))).thenAnswer(inv -> {
			UserActionToken t = inv.getArgument(0);
			return new UserActionToken(
					UUID.randomUUID(),
					t.realmId(),
					t.userId(),
					t.tokenType(),
					t.tokenHash(),
					t.expiresAt(),
					t.usedAt(),
					t.createdAt()
			);
		});

		IssuedActionToken verifyToken = actionTokenService.issueToken(
				REALM_ID, USER_ID, ActionTokenType.EMAIL_VERIFICATION);
		IssuedActionToken resetToken = actionTokenService.issueToken(
				REALM_ID, USER_ID, ActionTokenType.PASSWORD_RESET);

		assertThat(verifyToken.rawToken()).hasSize(43).matches("^[A-Za-z0-9_-]+$");
		assertThat(verifyToken.token().tokenHash())
				.hasSize(64)
				.isEqualTo(ActionTokenService.sha256Hex(verifyToken.rawToken()))
				.isNotEqualTo(verifyToken.rawToken());
		assertThat(verifyToken.token().expiresAt()).isEqualTo(FIXED_NOW.plus(Duration.ofHours(24)));
		assertThat(resetToken.token().expiresAt()).isEqualTo(FIXED_NOW.plus(Duration.ofMinutes(30)));

		assertThat(verifyToken.toString()).doesNotContain(verifyToken.rawToken()).contains("[REDACTED]");
		assertThat(verifyToken.token().toString())
				.doesNotContain(verifyToken.token().tokenHash())
				.contains("[REDACTED]");

		ArgumentCaptor<UserActionToken> savedCaptor = ArgumentCaptor.forClass(UserActionToken.class);
		verify(repository).invalidateUnusedForUserAndType(
				eq(REALM_ID), eq(USER_ID), eq(ActionTokenType.EMAIL_VERIFICATION), eq(FIXED_NOW));
		verify(repository).invalidateUnusedForUserAndType(
				eq(REALM_ID), eq(USER_ID), eq(ActionTokenType.PASSWORD_RESET), eq(FIXED_NOW));
		verify(repository, org.mockito.Mockito.times(2)).save(savedCaptor.capture());
	}

	@Test
	void rejectsExpiredUsedOrWrongTypeTokens() {
		String raw = "sample-raw-token-value-1234567890-abcdef";
		String hash = ActionTokenService.sha256Hex(raw);
		UUID tokenId = UUID.randomUUID();

		UserActionToken expired = new UserActionToken(
				tokenId, REALM_ID, USER_ID, ActionTokenType.PASSWORD_RESET, hash,
				FIXED_NOW, null, FIXED_NOW.minusSeconds(1800)
		);
		when(repository.findByRealmIdAndTokenHash(REALM_ID, hash)).thenReturn(Optional.of(expired));

		assertThatThrownBy(() -> actionTokenService.verifyToken(REALM_ID, ActionTokenType.PASSWORD_RESET, raw))
				.isInstanceOf(InvalidActionTokenException.class);

		UserActionToken valid = new UserActionToken(
				tokenId, REALM_ID, USER_ID, ActionTokenType.PASSWORD_RESET, hash,
				FIXED_NOW.plusSeconds(600), null, FIXED_NOW
		);
		when(repository.findByRealmIdAndTokenHash(REALM_ID, hash)).thenReturn(Optional.of(valid));

		assertThatThrownBy(() -> actionTokenService.verifyToken(REALM_ID, ActionTokenType.EMAIL_VERIFICATION, raw))
				.isInstanceOf(InvalidActionTokenException.class);

		when(repository.markUsedIfUnused(REALM_ID, tokenId, FIXED_NOW)).thenReturn(true);
		UserActionToken consumed = actionTokenService.consumeToken(REALM_ID, ActionTokenType.PASSWORD_RESET, raw);
		assertThat(consumed.usedAt()).isEqualTo(FIXED_NOW);
	}

}
