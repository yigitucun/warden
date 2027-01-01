package com.yigitucun.warden;

import java.security.SecureRandom;
import java.util.Base64;

import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * Shared Testcontainers PostgreSQL instance and ephemeral test master key reused across
 * full {@code @SpringBootTest} and sliced {@code @ApplicationModuleTest} suites so the JVM
 * starts only a single database container.
 */
public final class TestPostgresContainer {

	public static final PostgreSQLContainer INSTANCE = new PostgreSQLContainer("postgres:17-alpine");
	public static final String TEST_MASTER_KEY = generateTestMasterKey();

	static {
		INSTANCE.start();
	}

	private TestPostgresContainer() {
	}

	private static String generateTestMasterKey() {
		byte[] key = new byte[32];
		new SecureRandom().nextBytes(key);
		return Base64.getEncoder().encodeToString(key);
	}

}
