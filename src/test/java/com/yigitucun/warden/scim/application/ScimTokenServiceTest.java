package com.yigitucun.warden.scim.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.organization.application.OrganizationService;
import com.yigitucun.warden.organization.domain.Organization;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.scim.domain.ScimConstants;
import com.yigitucun.warden.scim.domain.ScimPrincipal;
import com.yigitucun.warden.scim.domain.ScimToken;
import com.yigitucun.warden.scim.infrastructure.ScimTokenRepository;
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
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ScimTokenServiceTest {

	private static final Instant NOW = Instant.parse("2026-05-01T12:00:00Z");
	private static final UUID REALM_A_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
	private static final UUID REALM_B_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");
	private static final UUID ORG_ID = UUID.fromString("33333333-3333-3333-3333-333333333333");

	@Mock
	private ScimTokenRepository tokenRepository;

	@Mock
	private RealmService realmService;

	@Mock
	private OrganizationService organizationService;

	@Mock
	private AuditLogService auditLogService;

	private ScimTokenService tokenService;

	@BeforeEach
	void setUp() {
		this.tokenService = new ScimTokenService(
				this.tokenRepository,
				this.realmService,
				this.organizationService,
				this.auditLogService,
				new SecureRandom(),
				Clock.fixed(NOW, ZoneOffset.UTC)
		);
	}

	@Test
	void createsTokenWithPrefixAndSha256HashWithoutPersistingRawToken() {
		Realm realm = Realm.create("acme", "Acme", NOW);
		Organization org = Organization.create("org_1234567890abcdef", REALM_A_ID, "engineering", "Engineering", NOW);
		when(this.realmService.getById(REALM_A_ID)).thenReturn(realm);
		when(this.organizationService.getById(REALM_A_ID, ORG_ID)).thenReturn(org);
		when(this.tokenRepository.insert(any(ScimToken.class))).thenAnswer(inv -> inv.getArgument(0));

		Instant expiresAt = NOW.plusSeconds(86400);
		ScimTokenCreated created = this.tokenService.createToken(
				REALM_A_ID, ORG_ID, "  Okta Production  ", expiresAt, "admin");

		String rawToken = created.rawToken();
		ScimToken persisted = created.token();

		assertThat(rawToken).startsWith(ScimConstants.TOKEN_PREFIX);
		assertThat(rawToken.length()).isGreaterThanOrEqualTo(40);
		assertThat(persisted.realmId()).isEqualTo(REALM_A_ID);
		assertThat(persisted.organizationId()).isEqualTo(ORG_ID);
		assertThat(persisted.name()).isEqualTo("Okta Production");
		assertThat(persisted.tokenPrefix()).isEqualTo(rawToken.substring(0, 14));
		assertThat(persisted.tokenHash()).isEqualTo(ScimTokenService.hashToken(rawToken));
		assertThat(persisted.tokenHash()).matches("^[0-9a-f]{64}$");
		assertThat(persisted.tokenHash()).isNotEqualTo(rawToken);
		assertThat(persisted.enabled()).isTrue();
		assertThat(persisted.revokedAt()).isNull();
		assertThat(persisted.expiresAt()).isEqualTo(expiresAt);

		// Redaction guarantees
		assertThat(persisted.toString()).doesNotContain(persisted.tokenHash()).doesNotContain(rawToken);
		assertThat(created.toString()).doesNotContain(rawToken);

		ArgumentCaptor<ScimToken> savedCaptor = ArgumentCaptor.forClass(ScimToken.class);
		verify(this.tokenRepository).insert(savedCaptor.capture());
		assertThat(savedCaptor.getValue().tokenHash()).isEqualTo(ScimTokenService.hashToken(rawToken));

		verify(this.auditLogService).record(
				eq(REALM_A_ID), isNull(), eq("admin"), eq(AuditAction.SCIM_TOKEN_CREATED),
				eq("SCIM_TOKEN"), eq(persisted.id().toString()), isNull(), isNull(), any()
		);
	}

	@Test
	void authenticatesActiveTokenAndThrottlesLastUsedUpdate() {
		String rawToken = "wscim_validTestTokenMaterial1234567890abcdef";
		String hash = ScimTokenService.hashToken(rawToken);
		UUID tokenId = UUID.randomUUID();

		ScimToken neverUsed = new ScimToken(
				tokenId, REALM_A_ID, ORG_ID, "Entra SCIM", "wscim_validTes", hash,
				true, NOW.plusSeconds(3600), null, "admin", NOW.minusSeconds(600), null);
		when(this.tokenRepository.findByRealmIdAndTokenHash(REALM_A_ID, hash))
				.thenReturn(Optional.of(neverUsed));

		Optional<ScimPrincipal> principal = this.tokenService.authenticate(REALM_A_ID, rawToken);
		assertThat(principal).isPresent();
		assertThat(principal.get().tokenId()).isEqualTo(tokenId);
		assertThat(principal.get().realmId()).isEqualTo(REALM_A_ID);
		assertThat(principal.get().organizationId()).isEqualTo(ORG_ID);
		assertThat(principal.get().tokenName()).isEqualTo("Entra SCIM");
		verify(this.tokenRepository).touchLastUsedIfStale(
				REALM_A_ID, tokenId, NOW, NOW.minus(ScimTokenService.LAST_USED_TOUCH_THRESHOLD));

		// Recently touched (10 seconds ago) -> skips write update
		ScimToken recentlyUsed = new ScimToken(
				tokenId, REALM_A_ID, ORG_ID, "Entra SCIM", "wscim_validTes", hash,
				true, NOW.plusSeconds(3600), NOW.minusSeconds(10), "admin", NOW.minusSeconds(600), null);
		when(this.tokenRepository.findByRealmIdAndTokenHash(REALM_A_ID, hash))
				.thenReturn(Optional.of(recentlyUsed));

		assertThat(this.tokenService.authenticate(REALM_A_ID, rawToken)).isPresent();
		// Still only called once (from the first call above)
		verify(this.tokenRepository).touchLastUsedIfStale(any(), any(), any(), any());
	}

	@Test
	void rejectsExpiredRevokedDisabledWrongRealmAndMalformedTokens() {
		String rawToken = "wscim_checkLifecycleToken1234567890abcdef";
		String hash = ScimTokenService.hashToken(rawToken);
		UUID tokenId = UUID.randomUUID();

		// Expired token
		ScimToken expired = new ScimToken(
				tokenId, REALM_A_ID, null, "Expired", "wscim_checkLif", hash,
				true, NOW.minusSeconds(1), null, "admin", NOW.minusSeconds(600), null);
		when(this.tokenRepository.findByRealmIdAndTokenHash(REALM_A_ID, hash)).thenReturn(Optional.of(expired));
		assertThat(this.tokenService.authenticate(REALM_A_ID, rawToken)).isEmpty();

		// Revoked token
		ScimToken revoked = new ScimToken(
				tokenId, REALM_A_ID, null, "Revoked", "wscim_checkLif", hash,
				true, null, null, "admin", NOW.minusSeconds(600), NOW.minusSeconds(5));
		when(this.tokenRepository.findByRealmIdAndTokenHash(REALM_A_ID, hash)).thenReturn(Optional.of(revoked));
		assertThat(this.tokenService.authenticate(REALM_A_ID, rawToken)).isEmpty();

		// Disabled token
		ScimToken disabled = new ScimToken(
				tokenId, REALM_A_ID, null, "Disabled", "wscim_checkLif", hash,
				false, null, null, "admin", NOW.minusSeconds(600), null);
		when(this.tokenRepository.findByRealmIdAndTokenHash(REALM_A_ID, hash)).thenReturn(Optional.of(disabled));
		assertThat(this.tokenService.authenticate(REALM_A_ID, rawToken)).isEmpty();

		// Wrong realm lookup returns empty
		when(this.tokenRepository.findByRealmIdAndTokenHash(REALM_B_ID, hash)).thenReturn(Optional.empty());
		assertThat(this.tokenService.authenticate(REALM_B_ID, rawToken)).isEmpty();

		// Wrong prefix / blank rejected without hitting DB
		assertThat(this.tokenService.authenticate(REALM_A_ID, null)).isEmpty();
		assertThat(this.tokenService.authenticate(REALM_A_ID, "   ")).isEmpty();
		assertThat(this.tokenService.authenticate(REALM_A_ID, "not_scim_prefix")).isEmpty();
		verify(this.tokenRepository, never()).touchLastUsedIfStale(any(), any(), any(), any());
	}

	@Test
	void rejectsPastExpiryAndBlankTokenNameOnCreate() {
		Realm realm = Realm.create("acme", "Acme", NOW);
		when(this.realmService.getById(REALM_A_ID)).thenReturn(realm);

		assertThatThrownBy(() -> this.tokenService.createToken(REALM_A_ID, null, "  ", null, "admin"))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> this.tokenService.createToken(
				REALM_A_ID, null, "Past Expiry", NOW.minusSeconds(1), "admin"))
				.isInstanceOf(IllegalArgumentException.class);
		verify(this.tokenRepository, never()).insert(any());
	}

	@Test
	void revokesTokenAndRecordsAuditEvent() {
		UUID tokenId = UUID.randomUUID();
		when(this.tokenRepository.revoke(REALM_A_ID, tokenId, NOW)).thenReturn(true);

		boolean revoked = this.tokenService.revokeToken(REALM_A_ID, tokenId, "operator");

		assertThat(revoked).isTrue();
		verify(this.auditLogService).record(
				eq(REALM_A_ID), isNull(), eq("operator"), eq(AuditAction.SCIM_TOKEN_REVOKED),
				eq("SCIM_TOKEN"), eq(tokenId.toString()), isNull(), isNull(), any()
		);
	}

	@Test
	void rejectsDeletingActiveTokenWithoutMutatingRepositoryOrAuditing() {
		UUID tokenId = UUID.randomUUID();
		UUID actorId = UUID.randomUUID();
		String hash = ScimTokenService.hashToken("wscim_activeTokenDeleteGuard1234567890");
		ScimToken activeToken = new ScimToken(
				tokenId, REALM_A_ID, ORG_ID, "Active Okta", "wscim_activeTo", hash,
				true, NOW.plusSeconds(3600), null, "admin", NOW.minusSeconds(600), null);
		when(this.tokenRepository.findByRealmIdAndId(REALM_A_ID, tokenId)).thenReturn(Optional.of(activeToken));

		assertThatThrownBy(() -> this.tokenService.deleteToken(
				REALM_A_ID, tokenId, actorId, "operator", "10.0.0.1", "TestAgent/1.0"))
				.isInstanceOf(ScimTokenConflictException.class);

		verify(this.tokenRepository, never()).deleteByRealmIdAndId(any(), any());
		verify(this.auditLogService, never()).record(any(), any(), any(), any(), any(), any(), any(), any(), any());
	}

	@Test
	void deletesRevokedTokenAndRecordsDetailedAuditEvent() {
		UUID tokenId = UUID.randomUUID();
		UUID actorId = UUID.randomUUID();
		String hash = ScimTokenService.hashToken("wscim_revokedTokenForDelete1234567890");
		ScimToken revokedToken = new ScimToken(
				tokenId, REALM_A_ID, ORG_ID, "Revoked Okta", "wscim_revokedT", hash,
				false, null, null, "admin", NOW.minusSeconds(600), NOW.minusSeconds(60));
		when(this.tokenRepository.findByRealmIdAndId(REALM_A_ID, tokenId)).thenReturn(Optional.of(revokedToken));
		when(this.tokenRepository.deleteByRealmIdAndId(REALM_A_ID, tokenId)).thenReturn(true);

		ScimToken deleted = this.tokenService.deleteToken(
				REALM_A_ID, tokenId, actorId, "operator", "10.0.0.5", "WardenBrowser/1.0");

		assertThat(deleted).isEqualTo(revokedToken);
		verify(this.tokenRepository).deleteByRealmIdAndId(REALM_A_ID, tokenId);

		ArgumentCaptor<String> detailsCaptor = ArgumentCaptor.forClass(String.class);
		verify(this.auditLogService).record(
				eq(REALM_A_ID),
				eq(actorId),
				eq("operator"),
				eq(AuditAction.SCIM_TOKEN_DELETED),
				eq("SCIM_TOKEN"),
				eq(tokenId.toString()),
				eq("10.0.0.5"),
				eq("WardenBrowser/1.0"),
				detailsCaptor.capture()
		);
		assertThat(detailsCaptor.getValue())
				.contains("tokenId=" + tokenId)
				.contains("name=Revoked Okta")
				.contains("tokenPrefix=wscim_revokedT")
				.contains("organizationId=" + ORG_ID)
				.contains("status=REVOKED")
				.doesNotContain(hash);
	}

	@Test
	void deletesExpiredTokenAndRecordsRealmScopeAuditEvent() {
		UUID tokenId = UUID.randomUUID();
		String hash = ScimTokenService.hashToken("wscim_expiredTokenForDelete1234567890");
		ScimToken expiredToken = new ScimToken(
				tokenId, REALM_A_ID, null, "Expired Entra", "wscim_expiredT", hash,
				true, NOW.minusSeconds(1), null, "admin", NOW.minusSeconds(600), null);
		when(this.tokenRepository.findByRealmIdAndId(REALM_A_ID, tokenId)).thenReturn(Optional.of(expiredToken));
		when(this.tokenRepository.deleteByRealmIdAndId(REALM_A_ID, tokenId)).thenReturn(true);

		ScimToken deleted = this.tokenService.deleteToken(REALM_A_ID, tokenId, "operator");

		assertThat(deleted).isEqualTo(expiredToken);
		verify(this.tokenRepository).deleteByRealmIdAndId(REALM_A_ID, tokenId);

		ArgumentCaptor<String> detailsCaptor = ArgumentCaptor.forClass(String.class);
		verify(this.auditLogService).record(
				eq(REALM_A_ID),
				isNull(),
				eq("operator"),
				eq(AuditAction.SCIM_TOKEN_DELETED),
				eq("SCIM_TOKEN"),
				eq(tokenId.toString()),
				isNull(),
				isNull(),
				detailsCaptor.capture()
		);
		assertThat(detailsCaptor.getValue())
				.contains("tokenId=" + tokenId)
				.contains("name=Expired Entra")
				.contains("tokenPrefix=wscim_expiredT")
				.contains("scope=realm")
				.contains("status=EXPIRED")
				.doesNotContain(hash);
	}

	@Test
	void throwsNotFoundWhenDeletingUnknownOrCrossRealmToken() {
		UUID tokenId = UUID.randomUUID();
		when(this.tokenRepository.findByRealmIdAndId(REALM_B_ID, tokenId)).thenReturn(Optional.empty());

		assertThatThrownBy(() -> this.tokenService.deleteToken(REALM_B_ID, tokenId, "operator"))
				.isInstanceOf(ScimTokenNotFoundException.class);

		verify(this.tokenRepository, never()).deleteByRealmIdAndId(any(), any());
		verify(this.auditLogService, never()).record(any(), any(), any(), any(), any(), any(), any(), any(), any());
	}

}
