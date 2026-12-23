package com.yigitucun.warden.observability;

import com.yigitucun.warden.AbstractIntegrationTest;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"management.endpoint.prometheus.access=read-only",
		"management.prometheus.metrics.export.enabled=true"
})
class ObservabilityIntegrationTest extends AbstractIntegrationTest {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private RealmService realmService;

	@Autowired
	private AuditLogService auditLogService;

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
				.andExpect(content().string(containsString("action=\"LOGIN_SUCCESS\"")));
	}

}
