package com.yigitucun.warden;

import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * Shared base class for sliced Spring Modulith {@code @ApplicationModuleTest} integration
 * tests. Intentionally omits {@code @SpringBootTest} so subclasses control module bootstrap
 * mode while reusing the single shared PostgreSQL container.
 */
@ActiveProfiles("test")
public abstract class AbstractModuleIntegrationTest {

	@ServiceConnection
	static final PostgreSQLContainer POSTGRES = TestPostgresContainer.INSTANCE;

	@DynamicPropertySource
	static void registerTestMasterKey(DynamicPropertyRegistry registry) {
		registry.add("warden.security.master-key", () -> TestPostgresContainer.TEST_MASTER_KEY);
		registry.add("warden.security.master-key-file", () -> "");
	}

}
