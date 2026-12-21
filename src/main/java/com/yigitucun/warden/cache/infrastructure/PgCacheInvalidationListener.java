package com.yigitucun.warden.cache.infrastructure;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.Objects;
import java.util.Properties;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import com.yigitucun.warden.cache.application.CacheInvalidationService;
import org.postgresql.PGConnection;
import org.postgresql.PGNotification;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

public class PgCacheInvalidationListener implements SmartLifecycle {

	private static final Logger log = LoggerFactory.getLogger(PgCacheInvalidationListener.class);
	private static final int DEFAULT_POLL_TIMEOUT_MS = 2_000;
	private static final long DEFAULT_INITIAL_BACKOFF_MS = 500L;
	private static final long DEFAULT_MAX_BACKOFF_MS = 15_000L;
	private static final Duration STOP_JOIN_TIMEOUT = Duration.ofSeconds(5);

	private final String jdbcUrl;
	private final String username;
	private final String password;
	private final CacheInvalidationService cacheInvalidationService;
	private final boolean enabled;
	private final int pollTimeoutMs;
	private final long initialBackoffMs;
	private final long maxBackoffMs;

	private final AtomicBoolean running = new AtomicBoolean(false);
	private final AtomicReference<Connection> activeConnection = new AtomicReference<>();
	private final AtomicReference<Thread> listenerThread = new AtomicReference<>();
	private final AtomicReference<CountDownLatch> listeningLatch = new AtomicReference<>(new CountDownLatch(1));

	public PgCacheInvalidationListener(
			String jdbcUrl,
			String username,
			String password,
			CacheInvalidationService cacheInvalidationService,
			boolean enabled
	) {
		this(
				jdbcUrl,
				username,
				password,
				cacheInvalidationService,
				enabled,
				DEFAULT_POLL_TIMEOUT_MS,
				DEFAULT_INITIAL_BACKOFF_MS,
				DEFAULT_MAX_BACKOFF_MS
		);
	}

	PgCacheInvalidationListener(
			String jdbcUrl,
			String username,
			String password,
			CacheInvalidationService cacheInvalidationService,
			boolean enabled,
			int pollTimeoutMs,
			long initialBackoffMs,
			long maxBackoffMs
	) {
		this.jdbcUrl = Objects.requireNonNull(jdbcUrl, "jdbcUrl must not be null");
		this.username = username;
		this.password = password;
		this.cacheInvalidationService = Objects.requireNonNull(cacheInvalidationService, "cacheInvalidationService must not be null");
		this.enabled = enabled;
		this.pollTimeoutMs = pollTimeoutMs;
		this.initialBackoffMs = initialBackoffMs;
		this.maxBackoffMs = maxBackoffMs;
	}

	@Override
	public boolean isAutoStartup() {
		return this.enabled;
	}

	@Override
	public void start() {
		if (!this.enabled) {
			return;
		}
		if (!this.running.compareAndSet(false, true)) {
			return;
		}
		this.listeningLatch.set(new CountDownLatch(1));
		Thread thread = Thread.ofVirtual()
				.name("warden-pg-cache-listener")
				.start(this::listenLoop);
		this.listenerThread.set(thread);
	}

	@Override
	public void stop() {
		if (!this.running.compareAndSet(true, false)) {
			return;
		}
		closeQuietly(this.activeConnection.getAndSet(null));
		Thread thread = this.listenerThread.getAndSet(null);
		if (thread != null) {
			thread.interrupt();
			try {
				thread.join(STOP_JOIN_TIMEOUT);
			}
			catch (InterruptedException ex) {
				Thread.currentThread().interrupt();
			}
		}
	}

	@Override
	public boolean isRunning() {
		return this.running.get();
	}

	public boolean awaitListening(Duration timeout) throws InterruptedException {
		return this.listeningLatch.get().await(timeout.toMillis(), TimeUnit.MILLISECONDS);
	}

	private void listenLoop() {
		long backoffMs = this.initialBackoffMs;
		boolean hasConnectedBefore = false;

		while (this.running.get()) {
			Connection connection = null;
			try {
				connection = openDedicatedConnection();
				this.activeConnection.set(connection);
				if (!this.running.get()) {
					break;
				}
				try (Statement statement = connection.createStatement()) {
					statement.execute("LISTEN " + CacheInvalidationService.CHANNEL_NAME);
				}
				if (hasConnectedBefore) {
					log.info("Reconnected PostgreSQL cache invalidation listener; invalidating local caches");
					this.cacheInvalidationService.invalidateAllLocal();
				}
				else {
					log.debug("PostgreSQL cache invalidation listener subscribed to channel '{}'",
							CacheInvalidationService.CHANNEL_NAME);
				}
				hasConnectedBefore = true;
				backoffMs = this.initialBackoffMs;
				this.listeningLatch.get().countDown();

				PGConnection pgConnection = connection.unwrap(PGConnection.class);
				while (this.running.get()) {
					PGNotification[] notifications = pgConnection.getNotifications(this.pollTimeoutMs);
					if (notifications != null) {
						for (PGNotification notification : notifications) {
							if (CacheInvalidationService.CHANNEL_NAME.equals(notification.getName())) {
								this.cacheInvalidationService.dispatch(notification.getParameter());
							}
						}
					}
				}
			}
			catch (SQLException ex) {
				if (!this.running.get()) {
					break;
				}
				log.warn("PostgreSQL cache invalidation listener error ({}); retrying in {} ms",
						ex.getMessage(), backoffMs);
				sleepBackoff(backoffMs);
				backoffMs = Math.min(backoffMs * 2, this.maxBackoffMs);
			}
			catch (RuntimeException ex) {
				if (!this.running.get()) {
					break;
				}
				log.warn("Unexpected error in PostgreSQL cache invalidation listener ({}); retrying in {} ms",
						ex.getMessage(), backoffMs);
				sleepBackoff(backoffMs);
				backoffMs = Math.min(backoffMs * 2, this.maxBackoffMs);
			}
			finally {
				this.activeConnection.compareAndSet(connection, null);
				closeQuietly(connection);
			}
		}
	}

	private Connection openDedicatedConnection() throws SQLException {
		Properties props = new Properties();
		if (this.username != null) {
			props.setProperty("user", this.username);
		}
		if (this.password != null) {
			props.setProperty("password", this.password);
		}
		props.setProperty("ApplicationName", "warden-cache-listener");
		props.setProperty("tcpKeepAlive", "true");
		props.setProperty("connectTimeout", "10");

		Connection connection = DriverManager.getConnection(this.jdbcUrl, props);
		connection.setAutoCommit(true);
		return connection;
	}

	private void sleepBackoff(long backoffMs) {
		if (!this.running.get()) {
			return;
		}
		try {
			Thread.sleep(backoffMs);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
		}
	}

	private static void closeQuietly(Connection connection) {
		if (connection == null) {
			return;
		}
		try {
			connection.close();
		}
		catch (SQLException ignored) {
		}
	}

}
