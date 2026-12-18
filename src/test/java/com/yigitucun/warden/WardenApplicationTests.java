package com.yigitucun.warden;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.health.actuate.endpoint.HealthEndpoint;
import org.springframework.boot.health.contributor.Status;
import org.springframework.jdbc.core.simple.JdbcClient;

import static org.assertj.core.api.Assertions.assertThat;

class WardenApplicationTests extends AbstractIntegrationTest {

	@Autowired
	private JdbcClient jdbcClient;

	@Autowired
	private HealthEndpoint healthEndpoint;

	@Test
	void contextLoadsAndAppliesSpringSessionMigration() {
		Integer tableCount = jdbcClient.sql("""
				SELECT COUNT(*)
				FROM information_schema.tables
				WHERE table_schema = 'public'
				  AND table_name IN ('spring_session', 'spring_session_attributes')
				""")
				.query(Integer.class)
				.single();

		assertThat(tableCount).isEqualTo(2);
	}

	@Test
	void healthEndpointIsUp() {
		assertThat(healthEndpoint.health().getStatus()).isEqualTo(Status.UP);
		assertThat(healthEndpoint.healthForPath("liveness").getStatus()).isEqualTo(Status.UP);
		assertThat(healthEndpoint.healthForPath("readiness").getStatus()).isEqualTo(Status.UP);
	}

}
