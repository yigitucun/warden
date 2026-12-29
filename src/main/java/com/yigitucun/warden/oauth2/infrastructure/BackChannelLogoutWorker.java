package com.yigitucun.warden.oauth2.infrastructure;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import com.yigitucun.warden.oauth2.application.BackChannelLogoutProperties;
import com.yigitucun.warden.oauth2.application.BackChannelLogoutService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

public class BackChannelLogoutWorker implements SmartLifecycle {

	private static final Logger log = LoggerFactory.getLogger(BackChannelLogoutWorker.class);
	private static final Duration STOP_JOIN_TIMEOUT = Duration.ofSeconds(5);

	private final BackChannelLogoutService deliveryService;
	private final BackChannelLogoutProperties properties;
	private final AtomicBoolean running = new AtomicBoolean(false);
	private final AtomicReference<Thread> workerThread = new AtomicReference<>();
	private final AtomicReference<CountDownLatch> stopSignal = new AtomicReference<>();

	public BackChannelLogoutWorker(
			BackChannelLogoutService deliveryService,
			BackChannelLogoutProperties properties
	) {
		this.deliveryService = deliveryService;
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
		this.stopSignal.set(new CountDownLatch(1));
		Thread thread = Thread.ofVirtual()
				.name("warden-oidc-backchannel-logout-worker")
				.start(this::pollLoop);
		this.workerThread.set(thread);
	}

	@Override
	public void stop() {
		if (!this.running.compareAndSet(true, false)) {
			return;
		}
		CountDownLatch latch = this.stopSignal.getAndSet(null);
		if (latch != null) {
			latch.countDown();
		}
		Thread thread = this.workerThread.getAndSet(null);
		if (thread != null) {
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

	private void pollLoop() {
		while (this.running.get()) {
			int processed = 0;
			try {
				processed = this.deliveryService.processDueBatch();
			}
			catch (RuntimeException ex) {
				if (!this.running.get()) {
					break;
				}
				log.warn("Back-channel logout delivery worker error: {}", ex.getMessage());
			}

			if (!this.running.get()) {
				break;
			}
			if (processed < this.properties.getBatchSize()) {
				sleepQuietly(this.properties.getPollIntervalMs());
			}
		}
	}

	private void sleepQuietly(long millis) {
		if (!this.running.get()) {
			return;
		}
		CountDownLatch latch = this.stopSignal.get();
		if (latch == null) {
			return;
		}
		try {
			latch.await(millis, TimeUnit.MILLISECONDS);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
		}
	}

}
