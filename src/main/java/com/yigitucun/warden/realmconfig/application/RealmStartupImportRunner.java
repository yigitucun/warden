package com.yigitucun.warden.realmconfig.application;

import java.io.IOException;
import java.io.InputStream;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;

import javax.sql.DataSource;

import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.stereotype.Component;

@Component
@Order(Ordered.LOWEST_PRECEDENCE)
public class RealmStartupImportRunner implements ApplicationRunner {

	public static final long ADVISORY_LOCK_KEY = 0x57415244454E494DL; // "WARDENIM"

	private static final Logger log = LoggerFactory.getLogger(RealmStartupImportRunner.class);

	private final RealmImportService realmImportService;
	private final ResourceLoader resourceLoader;
	private final @Nullable DataSource dataSource;
	private final String locations;
	private final String mode;
	private final Function<String, String> envResolver;

	@Autowired
	public RealmStartupImportRunner(
			RealmImportService realmImportService,
			ResourceLoader resourceLoader,
			@Nullable DataSource dataSource,
			@Value("${warden.import.locations:}") String locations,
			@Value("${warden.import.mode:skip-existing}") String mode
	) {
		this(realmImportService, resourceLoader, dataSource, locations, mode, System::getenv);
	}

	RealmStartupImportRunner(
			RealmImportService realmImportService,
			ResourceLoader resourceLoader,
			String locations,
			String mode,
			Function<String, String> envResolver
	) {
		this(realmImportService, resourceLoader, null, locations, mode, envResolver);
	}

	RealmStartupImportRunner(
			RealmImportService realmImportService,
			ResourceLoader resourceLoader,
			@Nullable DataSource dataSource,
			String locations,
			String mode,
			Function<String, String> envResolver
	) {
		this.realmImportService = realmImportService;
		this.resourceLoader = resourceLoader;
		this.dataSource = dataSource;
		this.locations = locations;
		this.mode = mode;
		this.envResolver = envResolver != null ? envResolver : System::getenv;
	}

	@Override
	public void run(ApplicationArguments args) {
		if (this.locations == null || this.locations.isBlank()) {
			return;
		}
		List<String> paths = Arrays.stream(this.locations.split(","))
				.map(String::trim)
				.filter(s -> !s.isEmpty())
				.toList();
		if (paths.isEmpty()) {
			return;
		}

		RealmImportStrategy strategy = RealmImportStrategy.parse(this.mode);
		if (strategy == RealmImportStrategy.CREATE_ONLY) {
			throw new RealmConfigException("Startup declarative import supports only 'skip-existing' or 'upsert' mode");
		}

		if (this.dataSource == null) {
			for (String location : paths) {
				importLocation(location, strategy);
			}
			return;
		}

		try (Connection lockConnection = this.dataSource.getConnection()) {
			acquireAdvisoryLock(lockConnection);
			try {
				for (String location : paths) {
					importLocation(location, strategy);
				}
			}
			finally {
				releaseAdvisoryLock(lockConnection);
			}
		}
		catch (SQLException ex) {
			throw new DataAccessResourceFailureException("Failed to coordinate startup import advisory lock", ex);
		}
	}

	private void importLocation(String location, RealmImportStrategy strategy) {
		Resource resource = resolveResource(location);
		if (!resource.exists()) {
			throw new RealmConfigException("Startup realm import file not found: " + location);
		}
		RealmExportFormat format = RealmExportFormat.fromFilename(location);
		byte[] bytes = readBoundedBytes(resource, location);
		RealmImportSummary summary = this.realmImportService.importStartupConfig(bytes, format, strategy, this.envResolver);
		log.info(
				"Declarative startup import applied realm '{}' from '{}' (mode={}, created={}, updated={}, skipped={})",
				summary.realmSlug(),
				location,
				strategy,
				summary.createdCount(),
				summary.updatedCount(),
				summary.skippedCount()
		);
	}

	private Resource resolveResource(String location) {
		if (location.startsWith("classpath:") || location.startsWith("file:")) {
			return this.resourceLoader.getResource(location);
		}
		return this.resourceLoader.getResource("file:" + location);
	}

	private static byte[] readBoundedBytes(Resource resource, String location) {
		try (InputStream inputStream = resource.getInputStream()) {
			byte[] bytes = inputStream.readNBytes(RealmConfigCodec.MAX_PAYLOAD_BYTES + 1);
			if (bytes.length > RealmConfigCodec.MAX_PAYLOAD_BYTES) {
				throw new RealmConfigException("Startup realm import file exceeds maximum allowed size: " + location);
			}
			return bytes;
		}
		catch (IOException ex) {
			throw new RealmConfigException("Failed to read startup realm import file: " + location, ex);
		}
	}

	private static void acquireAdvisoryLock(Connection connection) throws SQLException {
		try (PreparedStatement stmt = connection.prepareStatement("SELECT pg_advisory_lock(?)")) {
			stmt.setLong(1, ADVISORY_LOCK_KEY);
			stmt.execute();
			if (!connection.getAutoCommit()) {
				connection.commit();
			}
		}
	}

	private static void releaseAdvisoryLock(Connection connection) {
		try (PreparedStatement stmt = connection.prepareStatement("SELECT pg_advisory_unlock(?)")) {
			stmt.setLong(1, ADVISORY_LOCK_KEY);
			stmt.execute();
			if (!connection.getAutoCommit()) {
				connection.commit();
			}
		}
		catch (SQLException ex) {
			log.warn("Failed to release startup import advisory lock: {}", ex.getMessage());
		}
	}

}
