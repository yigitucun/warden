package com.yigitucun.warden.oauth2.infrastructure;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class WardenJwtAssertionReplayCacheTest {

	private static final Instant FIXED_NOW = Instant.parse("2026-12-31T00:00:00Z");

	@Test
	void hashesJtiDeterministicallyAs64CharLowercaseSha256Hex() {
		String jti = "assertion-jti-" + "x".repeat(4096);

		String hash1 = WardenJwtAssertionReplayCache.sha256Hex(jti);
		String hash2 = WardenJwtAssertionReplayCache.sha256Hex(jti);

		assertThat(hash1)
				.hasSize(64)
				.matches("^[0-9a-f]{64}$")
				.isEqualTo(hash2)
				.doesNotContain("assertion-jti");
	}

	@Test
	void resolvesExpiryWithDefaultAndMaxLifetimeBounds() {
		assertThat(WardenJwtAssertionReplayCache.resolveExpiry(FIXED_NOW, null))
				.isEqualTo(FIXED_NOW.plus(WardenJwtAssertionReplayCache.DEFAULT_TTL));
		assertThat(WardenJwtAssertionReplayCache.resolveExpiry(FIXED_NOW, FIXED_NOW))
				.isEqualTo(FIXED_NOW.plus(WardenJwtAssertionReplayCache.DEFAULT_TTL));
		assertThat(WardenJwtAssertionReplayCache.resolveExpiry(FIXED_NOW, FIXED_NOW.minusSeconds(30)))
				.isEqualTo(FIXED_NOW.plus(WardenJwtAssertionReplayCache.DEFAULT_TTL));

		Instant withinLimit = FIXED_NOW.plus(Duration.ofMinutes(3));
		assertThat(WardenJwtAssertionReplayCache.resolveExpiry(FIXED_NOW, withinLimit))
				.isEqualTo(withinLimit);

		Instant farFuture = FIXED_NOW.plus(Duration.ofDays(365));
		assertThat(WardenJwtAssertionReplayCache.resolveExpiry(FIXED_NOW, farFuture))
				.isEqualTo(FIXED_NOW.plus(WardenJwtAssertionReplayCache.MAX_TTL));
	}

	@Test
	void validatesRequiredTenantAndClientParametersAndSkipsBlankJti() {
		JdbcClient jdbcClient = mock(JdbcClient.class);
		WardenJwtAssertionReplayCache cache = new WardenJwtAssertionReplayCache(
				jdbcClient, Clock.fixed(FIXED_NOW, ZoneOffset.UTC));
		UUID realmId = UUID.randomUUID();

		assertThatThrownBy(() -> cache.markIfUnused(null, "client-a", "jti-1", FIXED_NOW.plusSeconds(60)))
				.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> cache.markIfUnused(realmId, "  ", "jti-1", FIXED_NOW.plusSeconds(60)))
				.isInstanceOf(IllegalArgumentException.class);

		assertThat(cache.markIfUnused(realmId, "client-a", null, FIXED_NOW.plusSeconds(60))).isFalse();
		assertThat(cache.markIfUnused(realmId, "client-a", "   ", FIXED_NOW.plusSeconds(60))).isFalse();
		verify(jdbcClient, never()).sql(anyString());
	}

	@Test
	void returnsTrueOnInsertOrExpiredOverwriteAndFalseOnActiveReplayWithoutPassingRawJti() {
		JdbcClient jdbcClient = mock(JdbcClient.class);
		JdbcClient.StatementSpec spec = mock(JdbcClient.StatementSpec.class);
		when(jdbcClient.sql(anyString())).thenReturn(spec);
		when(spec.param(anyString(), any())).thenReturn(spec);
		when(spec.update()).thenReturn(1, 0);

		WardenJwtAssertionReplayCache cache = new WardenJwtAssertionReplayCache(
				jdbcClient, Clock.fixed(FIXED_NOW, ZoneOffset.UTC));
		UUID realmId = UUID.randomUUID();
		String rawJti = "secret-raw-jti-value-12345";
		String expectedHash = WardenJwtAssertionReplayCache.sha256Hex(rawJti);
		Instant farFuture = FIXED_NOW.plus(Duration.ofHours(48));

		assertThat(cache.markIfUnused(realmId, "client-a", rawJti, farFuture)).isTrue();
		assertThat(cache.markIfUnused(realmId, "client-a", rawJti, farFuture)).isFalse();

		verify(spec, never()).param(anyString(), eq(rawJti));
		verify(spec, org.mockito.Mockito.times(2)).param("realmId", realmId);
		verify(spec, org.mockito.Mockito.times(2)).param("clientId", "client-a");
		verify(spec, org.mockito.Mockito.times(2)).param("jtiHash", expectedHash);
		verify(spec, org.mockito.Mockito.times(2))
				.param("expiresAt", Timestamp.from(FIXED_NOW.plus(WardenJwtAssertionReplayCache.MAX_TTL)));
		verify(spec, org.mockito.Mockito.times(2)).param("now", Timestamp.from(FIXED_NOW));
	}

}
