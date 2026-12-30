package com.yigitucun.warden.observability;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.cache.infrastructure.PgCacheInvalidationListener;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import java.time.Duration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"management.endpoint.prometheus.access=read-only",
		"management.prometheus.metrics.export.enabled=true",
		"management.endpoint.health.show-details=always"
})
class ObservabilityIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private AuditLogService auditLogService;

	@Autowired
	private PgCacheInvalidationListener pgCacheInvalidationListener;

	@Autowired
	private JdbcClient jdbcClient;

	@AfterEach
	void tearDown() {
		this.jdbcClient.sql("DELETE FROM audit_logs").update();
	}

	@Test
	void exposesPrometheusMetricsIncludingAuditEventCountersWhenEnabled() throws Exception {
		Realm master = this.realmService.findByName(Realm.MASTER_NAME)
				.orElseGet(() -> this.realmService.create(Realm.MASTER_NAME, "Master"));
		this.auditLogService.record(
				master.id(),
				null,
				"metrics-test",
				AuditAction.LOGIN_SUCCESS,
				"USER",
				"metrics-user",
				"127.0.0.1",
				"JUnit",
				"metrics check"
		);

		this.mockMvc.perform(get("/actuator/prometheus"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("warden_audit_events_total")))
				.andExpect(content().string(containsString("action=\"LOGIN_SUCCESS\"")))
				.andExpect(content().string(containsString("warden_argon2_permits_available")))
				.andExpect(content().string(containsString("warden_argon2_wait_duration_seconds_count")))
				.andExpect(content().string(containsString("warden_argon2_rejected_total")))
				.andExpect(content().string(containsString("warden_cache_pg_listener_connected")))
				.andExpect(content().string(containsString("warden_cache_pg_listener_reconnects_total")))
				.andExpect(content().string(containsString("warden_outbox_due_count")))
				.andExpect(content().string(containsString("warden_outbox_oldest_age_seconds")))
				.andExpect(content().string(containsString("warden_outbox_delivery_duration_seconds_count")))
				.andExpect(content().string(containsString("warden_ratelimit_requests_total")))
				.andExpect(content().string(containsString("warden_oauth2_token_signed_seconds_count")))
				.andExpect(content().string(containsString("cache=\"warden.realm.by_name\"")))
				.andExpect(content().string(containsString("cache=\"warden.oauth2_client.by_client_id\"")))
				.andExpect(content().string(containsString("cache=\"warden.jwk.public_set\"")));
	}

	@Test
	void exposesPgCacheInvalidationHealthOnAggregateHealthOnlyAndKeepsProbesIsolated() throws Exception {
		assertThat(this.pgCacheInvalidationListener.awaitListening(Duration.ofSeconds(5))).isTrue();

		this.mockMvc.perform(get("/actuator/health"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("\"pgCacheInvalidation\"")));

		this.mockMvc.perform(get("/actuator/health/liveness"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("\"livenessState\"")))
				.andExpect(content().string(not(containsString("\"pgCacheInvalidation\""))));

		this.mockMvc.perform(get("/actuator/health/readiness"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("\"readinessState\"")))
				.andExpect(content().string(not(containsString("\"pgCacheInvalidation\""))));
	}

}
