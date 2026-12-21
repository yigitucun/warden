package com.yigitucun.warden.webhook.infrastructure;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import com.yigitucun.warden.webhook.application.WebhookDeliveryService;
import com.yigitucun.warden.webhook.application.WebhookProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

public class WebhookDeliveryWorker implements SmartLifecycle {

	private static final Logger log = LoggerFactory.getLogger(WebhookDeliveryWorker.class);
	private static final Duration STOP_JOIN_TIMEOUT = Duration.ofSeconds(5);

	private final WebhookDeliveryService deliveryService;
	private final WebhookProperties properties;
	private final AtomicBoolean running = new AtomicBoolean(false);
	private final AtomicReference<Thread> workerThread = new AtomicReference<>();

	public WebhookDeliveryWorker(WebhookDeliveryService deliveryService, WebhookProperties properties) {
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
		Thread thread = Thread.ofVirtual()
				.name("warden-webhook-worker")
				.start(this::pollLoop);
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
				log.warn("Webhook delivery worker error: {}", ex.getMessage());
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
		try {
			Thread.sleep(millis);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
		}
	}

}
