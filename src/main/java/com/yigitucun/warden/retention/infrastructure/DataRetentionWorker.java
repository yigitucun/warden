package com.yigitucun.warden.retention.infrastructure;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import com.yigitucun.warden.retention.application.DataRetentionProperties;
import com.yigitucun.warden.retention.application.DataRetentionService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

public class DataRetentionWorker implements SmartLifecycle {

	private static final Logger log = LoggerFactory.getLogger(DataRetentionWorker.class);
	private static final Duration STOP_JOIN_TIMEOUT = Duration.ofSeconds(5);

	private final DataRetentionService retentionService;
	private final DataRetentionProperties properties;
	private final AtomicBoolean running = new AtomicBoolean(false);
	private final AtomicReference<Thread> workerThread = new AtomicReference<>();

	public DataRetentionWorker(DataRetentionService retentionService, DataRetentionProperties properties) {
		this.retentionService = retentionService;
		this.properties = properties;
	}

	@Override
	public boolean isAutoStartup() {
		return this.properties.isEnabled();
	}

	@Override
	public void start() {
		if (!this.properties.isEnabled()) {
			return;
		}
		if (!this.running.compareAndSet(false, true)) {
			return;
		}
		Thread thread = Thread.ofVirtual()
				.name("warden-retention-worker")
				.start(this::runLoop);
		this.workerThread.set(thread);
	}

	@Override
	public void stop() {
		if (!this.running.compareAndSet(true, false)) {
			return;
		}
		Thread thread = this.workerThread.getAndSet(null);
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

	private void runLoop() {
		sleepQuietly(this.properties.getInitialDelay().toMillis());
		while (this.running.get()) {
			try {
				this.retentionService.runCleanup();
			}
			catch (RuntimeException ex) {
				if (!this.running.get()) {
					break;
				}
				log.warn("Data retention worker error: {}", ex.getMessage());
			}
			if (!this.running.get()) {
				break;
			}
			sleepQuietly(this.properties.getInterval().toMillis());
		}
	}

	private void sleepQuietly(long millis) {
		if (millis <= 0 || !this.running.get()) {
			return;
		}
		try {
			Thread.sleep(millis);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
		}
	}

}
