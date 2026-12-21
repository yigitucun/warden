package com.yigitucun.warden.cache.application;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.jdbc.core.simple.JdbcClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class CacheInvalidationServiceTest {

	@Test
	void formatsAndParsesValidPayloads() {
		String formatted = CacheInvalidationPayload.format("realm-branding", "550e8400-e29b-41d4-a716-446655440000");
		assertThat(formatted).isEqualTo("realm-branding:550e8400-e29b-41d4-a716-446655440000");

		Optional<CacheInvalidationPayload> parsed = CacheInvalidationPayload.parse(formatted);
		assertThat(parsed).isPresent();
		assertThat(parsed.get().cacheName()).isEqualTo("realm-branding");
		assertThat(parsed.get().key()).isEqualTo("550e8400-e29b-41d4-a716-446655440000");
		assertThat(parsed.get().isWildcard()).isFalse();

		String wildcard = CacheInvalidationPayload.format("jwk", CacheInvalidationPayload.WILDCARD);
		Optional<CacheInvalidationPayload> parsedWildcard = CacheInvalidationPayload.parse(wildcard);
		assertThat(parsedWildcard).isPresent();
		assertThat(parsedWildcard.get().isWildcard()).isTrue();
	}

	@Test
	void rejectsInvalidFormatInputsAndIgnoresMalformedPayloads() {
		assertThatIllegalArgumentException()
				.isThrownBy(() -> CacheInvalidationPayload.format("Bad Name", "key"));
		assertThatIllegalArgumentException()
				.isThrownBy(() -> CacheInvalidationPayload.format("realm", "bad key"));
		assertThatIllegalArgumentException()
				.isThrownBy(() -> CacheInvalidationPayload.format("realm", "a".repeat(600)));

		assertThat(CacheInvalidationPayload.parse(null)).isEmpty();
		assertThat(CacheInvalidationPayload.parse("")).isEmpty();
		assertThat(CacheInvalidationPayload.parse("no-colon")).isEmpty();
		assertThat(CacheInvalidationPayload.parse(":missing-cache")).isEmpty();
		assertThat(CacheInvalidationPayload.parse("realm:")).isEmpty();
		assertThat(CacheInvalidationPayload.parse("UPPER:key")).isEmpty();
		assertThat(CacheInvalidationPayload.parse("realm:has space")).isEmpty();
		assertThat(CacheInvalidationPayload.parse("realm:has\nnewline")).isEmpty();
		assertThat(CacheInvalidationPayload.parse("realm:" + "x".repeat(600))).isEmpty();
	}

	@Test
	void dispatchRoutesKnownCacheAndSafelyIgnoresUnknownMalformedAndThrowingHandlers() {
		CacheInvalidationService service = new CacheInvalidationService(null, false);
		List<String> received = new ArrayList<>();
		service.register("realm", received::add);
		service.register("broken", key -> {
			throw new IllegalStateException("boom");
		});

		service.dispatch("realm:abc/acme");
		service.dispatch("unknown-cache:123");
		service.dispatch("malformed-payload");
		service.dispatch(null);
		service.dispatch("broken:123");

		assertThat(received).containsExactly("abc/acme");
	}

	@Test
	void publishIsNoOpWhenDisabled() {
		JdbcClient jdbcClient = mock(JdbcClient.class);
		CacheInvalidationService service = new CacheInvalidationService(jdbcClient, false);

		service.publish("realm", "id/acme");
		service.publishAll("realm");

		verifyNoInteractions(jdbcClient);
	}

	@Test
	void publishExecutesPgNotifyWhenEnabled() {
		JdbcClient jdbcClient = mock(JdbcClient.class);
		JdbcClient.StatementSpec statementSpec = mock(JdbcClient.StatementSpec.class);
		when(jdbcClient.sql("SELECT pg_notify(:channel, :payload)")).thenReturn(statementSpec);
		when(statementSpec.param(anyString(), any())).thenReturn(statementSpec);

		CacheInvalidationService service = new CacheInvalidationService(jdbcClient, true);
		service.publish("jwk", "550e8400-e29b-41d4-a716-446655440000");

		verify(jdbcClient).sql("SELECT pg_notify(:channel, :payload)");
		verify(statementSpec).param("channel", CacheInvalidationService.CHANNEL_NAME);
		verify(statementSpec).param("payload", "jwk:550e8400-e29b-41d4-a716-446655440000");
		verify(statementSpec).query(any(RowCallbackHandler.class));
	}

	@Test
	void invalidateAllLocalDispatchesWildcardToAllRegisteredCaches() {
		CacheInvalidationService service = new CacheInvalidationService(null, false);
		List<String> realmKeys = new ArrayList<>();
		List<String> jwkKeys = new ArrayList<>();
		service.register("realm", realmKeys::add);
		service.register("jwk", jwkKeys::add);

		service.invalidateAllLocal();

		assertThat(realmKeys).containsExactly(CacheInvalidationPayload.WILDCARD);
		assertThat(jwkKeys).containsExactly(CacheInvalidationPayload.WILDCARD);
	}

}
