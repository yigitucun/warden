package com.yigitucun.warden.cache.infrastructure;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import com.yigitucun.warden.cache.application.CacheInvalidationPayload;
import com.yigitucun.warden.cache.application.CacheInvalidationService;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import org.jspecify.annotations.Nullable;
import org.postgresql.PGConnection;
import org.postgresql.PGNotification;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

public class PgCacheInvalidationListener implements SmartLifecycle {

	public static final String METRIC_CONNECTED = "warden.cache.pg_listener.connected";
	public static final String METRIC_RECONNECTS = "warden.cache.pg_listener.reconnects";
	public static final String METRIC_NOTIFICATIONS = "warden.cache.pg_listener.notifications";
	public static final String UNKNOWN_CACHE_TAG = "other";

	private static final Set<String> KNOWN_CACHE_NAMES = Set.of(
			"realm",
			"oauth2-client",
			"jwk",
			"idp",
			"realm-branding",
			"realm-smtp",
			"realm-forward-auth",
			CacheInvalidationService.CACHE_FORWARD_AUTH_USER,
			CacheInvalidationService.CACHE_REALM_WEBHOOK,
			CacheInvalidationService.CACHE_ATTACK_PROTECTION_SETTINGS,
			CacheInvalidationService.CACHE_SECURITY_IP_BLOCKS,
			CacheInvalidationService.CACHE_EMAIL_TEMPLATES,
			CacheInvalidationService.CACHE_SUPER_ADMIN
	);

	private static final Logger log = LoggerFactory.getLogger(PgCacheInvalidationListener.class);
	private static final int DEFAULT_POLL_TIMEOUT_MS = 2_000;
	private static final long DEFAULT_INITIAL_BACKOFF_MS = 500L;
	private static final long DEFAULT_MAX_BACKOFF_MS = 15_000L;
	private static final long DEFAULT_HEARTBEAT_INTERVAL_MS = 30_000L;
	private static final int DEFAULT_HEARTBEAT_TIMEOUT_SECONDS = 5;
	private static final Duration INITIAL_CONNECT_WAIT = Duration.ofSeconds(2);
	private static final Duration STOP_JOIN_TIMEOUT = Duration.ofSeconds(5);

	private final String jdbcUrl;
	private final String username;
	private final String password;
	private final CacheInvalidationService cacheInvalidationService;
	private final boolean enabled;
	private final int pollTimeoutMs;
	private final long initialBackoffMs;
	private final long maxBackoffMs;
	private final long heartbeatIntervalMs;
	private final int heartbeatTimeoutSeconds;
	private final ConnectionOpener connectionOpener;
	private final @Nullable MeterRegistry meterRegistry;
	private final @Nullable Counter reconnectCounter;

	private final AtomicBoolean running = new AtomicBoolean(false);
	private final AtomicBoolean connected = new AtomicBoolean(false);
	private final AtomicLong reconnectCount = new AtomicLong(0L);
	private final AtomicReference<@Nullable Instant> lastConnectedAt = new AtomicReference<>();
	private final AtomicReference<Connection> activeConnection = new AtomicReference<>();
	private final AtomicReference<Thread> listenerThread = new AtomicReference<>();
	private final AtomicReference<CountDownLatch> listeningLatch = new AtomicReference<>(new CountDownLatch(1));
	private final AtomicReference<CountDownLatch> initialAttemptLatch = new AtomicReference<>(new CountDownLatch(1));

	public PgCacheInvalidationListener(
			String jdbcUrl,
			String username,
			String password,
			CacheInvalidationService cacheInvalidationService,
			boolean enabled
	) {
		this(jdbcUrl, username, password, cacheInvalidationService, enabled, null);
	}

	public PgCacheInvalidationListener(
			String jdbcUrl,
			String username,
			String password,
			CacheInvalidationService cacheInvalidationService,
			boolean enabled,
			@Nullable MeterRegistry meterRegistry
	) {
		this(
				jdbcUrl,
				username,
				password,
				cacheInvalidationService,
				enabled,
				DEFAULT_POLL_TIMEOUT_MS,
				DEFAULT_INITIAL_BACKOFF_MS,
				DEFAULT_MAX_BACKOFF_MS,
				DEFAULT_HEARTBEAT_INTERVAL_MS,
				DEFAULT_HEARTBEAT_TIMEOUT_SECONDS,
				null,
				meterRegistry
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
		this(
				jdbcUrl,
				username,
				password,
				cacheInvalidationService,
				enabled,
				pollTimeoutMs,
				initialBackoffMs,
				maxBackoffMs,
				DEFAULT_HEARTBEAT_INTERVAL_MS,
				DEFAULT_HEARTBEAT_TIMEOUT_SECONDS,
				null,
				null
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
			long maxBackoffMs,
			long heartbeatIntervalMs,
			int heartbeatTimeoutSeconds,
			@Nullable ConnectionOpener connectionOpener
	) {
		this(
				jdbcUrl,
				username,
				password,
				cacheInvalidationService,
				enabled,
				pollTimeoutMs,
				initialBackoffMs,
				maxBackoffMs,
				heartbeatIntervalMs,
				heartbeatTimeoutSeconds,
				connectionOpener,
				null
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
			long maxBackoffMs,
			long heartbeatIntervalMs,
			int heartbeatTimeoutSeconds,
			@Nullable ConnectionOpener connectionOpener,
			@Nullable MeterRegistry meterRegistry
	) {
		this.jdbcUrl = Objects.requireNonNull(jdbcUrl, "jdbcUrl must not be null");
		this.username = username;
		this.password = password;
		this.cacheInvalidationService = Objects.requireNonNull(cacheInvalidationService, "cacheInvalidationService must not be null");
		this.enabled = enabled;
		this.pollTimeoutMs = pollTimeoutMs;
		this.initialBackoffMs = initialBackoffMs;
		this.maxBackoffMs = maxBackoffMs;
		this.heartbeatIntervalMs = heartbeatIntervalMs;
		this.heartbeatTimeoutSeconds = Math.max(1, heartbeatTimeoutSeconds);
		this.connectionOpener = connectionOpener != null ? connectionOpener : this::openDedicatedConnection;
		this.meterRegistry = meterRegistry;
		if (meterRegistry != null) {
			Gauge.builder(METRIC_CONNECTED, this.connected, flag -> flag.get() ? 1.0 : 0.0)
					.description("Whether the PostgreSQL LISTEN/NOTIFY cache invalidation listener is connected (1=connected, 0=disconnected)")
					.register(meterRegistry);
			this.reconnectCounter = Counter.builder(METRIC_RECONNECTS)
					.description("Total reconnections of the PostgreSQL LISTEN/NOTIFY cache invalidation listener")
					.register(meterRegistry);
		}
		else {
			this.reconnectCounter = null;
		}
	}

	@Override
	public boolean isAutoStartup() {
		return this.enabled;
	}

	public boolean isEnabled() {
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
		CountDownLatch startupLatch = new CountDownLatch(1);
		this.initialAttemptLatch.set(startupLatch);
		Thread thread = Thread.ofVirtual()
				.name("warden-pg-cache-listener")
				.start(this::listenLoop);
		this.listenerThread.set(thread);
		try {
			startupLatch.await(INITIAL_CONNECT_WAIT.toMillis(), TimeUnit.MILLISECONDS);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
		}
	}

	@Override
	public void stop() {
		if (!this.running.compareAndSet(true, false)) {
			return;
		}
		this.connected.set(false);
		this.initialAttemptLatch.get().countDown();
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

	public boolean isConnected() {
		return this.connected.get();
	}

	public long getReconnectCount() {
		return this.reconnectCount.get();
	}

	public @Nullable Instant getLastConnectedAt() {
		return this.lastConnectedAt.get();
	}

	public boolean awaitListening(Duration timeout) throws InterruptedException {
		return this.listeningLatch.get().await(timeout.toMillis(), TimeUnit.MILLISECONDS);
	}

	static String resolveNotificationCacheTag(@Nullable String rawPayload) {
		return CacheInvalidationPayload.parse(rawPayload)
				.map(CacheInvalidationPayload::cacheName)
				.filter(KNOWN_CACHE_NAMES::contains)
				.orElse(UNKNOWN_CACHE_TAG);
	}

	private void recordNotificationMetric(@Nullable String rawPayload) {
		if (this.meterRegistry == null) {
			return;
		}
		String cacheTag = resolveNotificationCacheTag(rawPayload);
		Counter.builder(METRIC_NOTIFICATIONS)
				.description("Total PostgreSQL LISTEN/NOTIFY cache invalidation notifications received")
				.tag("cache", cacheTag)
				.register(this.meterRegistry)
				.increment();
	}

	private void listenLoop() {
		long backoffMs = this.initialBackoffMs;
		boolean hasConnectedBefore = false;
		boolean hadConnectFailure = false;

		while (this.running.get()) {
			Connection connection = null;
			try {
				try {
					connection = this.connectionOpener.open();
					this.activeConnection.set(connection);
					if (!this.running.get()) {
						break;
					}
					try (Statement statement = connection.createStatement()) {
						statement.execute("LISTEN " + CacheInvalidationService.CHANNEL_NAME);
					}
					if (hasConnectedBefore || hadConnectFailure) {
						if (hasConnectedBefore) {
							this.reconnectCount.incrementAndGet();
							if (this.reconnectCounter != null) {
								this.reconnectCounter.increment();
							}
							log.info("Reconnected PostgreSQL cache invalidation listener; invalidating local caches");
						}
						else {
							log.info("Connected PostgreSQL cache invalidation listener after initial connection failure; invalidating local caches");
						}
						this.cacheInvalidationService.invalidateAllLocal();
					}
					else {
						log.debug("PostgreSQL cache invalidation listener subscribed to channel '{}'",
								CacheInvalidationService.CHANNEL_NAME);
					}
					hasConnectedBefore = true;
					hadConnectFailure = false;
					backoffMs = this.initialBackoffMs;
					this.connected.set(true);
					this.lastConnectedAt.set(Instant.now());
					this.listeningLatch.get().countDown();
					this.initialAttemptLatch.get().countDown();

					PGConnection pgConnection = connection.unwrap(PGConnection.class);
					long lastHeartbeatNanos = System.nanoTime();
					while (this.running.get()) {
						PGNotification[] notifications = pgConnection.getNotifications(this.pollTimeoutMs);
						if (notifications != null) {
							for (PGNotification notification : notifications) {
								if (CacheInvalidationService.CHANNEL_NAME.equals(notification.getName())) {
									String rawPayload = notification.getParameter();
									recordNotificationMetric(rawPayload);
									this.cacheInvalidationService.dispatch(rawPayload);
								}
							}
						}
						if (!this.running.get()) {
							break;
						}
						if (this.heartbeatIntervalMs > 0L
								&& TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - lastHeartbeatNanos)
								>= this.heartbeatIntervalMs) {
							checkHeartbeat(connection);
							lastHeartbeatNanos = System.nanoTime();
						}
					}
				}
				finally {
					this.connected.set(false);
					this.activeConnection.compareAndSet(connection, null);
					closeQuietly(connection);
				}
			}
			catch (SQLException ex) {
				this.initialAttemptLatch.get().countDown();
				if (!this.running.get()) {
					break;
				}
				hadConnectFailure = true;
				log.warn("PostgreSQL cache invalidation listener error ({}); retrying in {} ms",
						ex.getMessage(), backoffMs);
				sleepBackoff(backoffMs);
				backoffMs = Math.min(backoffMs * 2, this.maxBackoffMs);
			}
			catch (RuntimeException ex) {
				this.initialAttemptLatch.get().countDown();
				if (!this.running.get()) {
					break;
				}
				hadConnectFailure = true;
				log.warn("Unexpected error in PostgreSQL cache invalidation listener ({}); retrying in {} ms",
						ex.getMessage(), backoffMs);
				sleepBackoff(backoffMs);
				backoffMs = Math.min(backoffMs * 2, this.maxBackoffMs);
			}
		}
	}

	private void checkHeartbeat(Connection connection) throws SQLException {
		if (!connection.isValid(this.heartbeatTimeoutSeconds)) {
			throw new SQLException("PostgreSQL cache invalidation listener heartbeat failed");
		}
	}

	private Connection openDedicatedConnection() throws SQLException {
		Connection connection = DriverManager.getConnection(this.jdbcUrl, buildConnectionProperties());
		connection.setAutoCommit(true);
		return connection;
	}

	Properties buildConnectionProperties() {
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
		int socketTimeoutSeconds = Math.max(
				15,
				Math.max(this.heartbeatTimeoutSeconds + 5, (int) Math.ceil(this.pollTimeoutMs / 1000.0) + 10)
		);
		props.setProperty("socketTimeout", String.valueOf(socketTimeoutSeconds));
		return props;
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

	@FunctionalInterface
	interface ConnectionOpener {

		Connection open() throws SQLException;

	}

}
