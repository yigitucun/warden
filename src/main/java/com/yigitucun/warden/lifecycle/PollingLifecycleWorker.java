package com.yigitucun.warden.lifecycle;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

/**
 * Shared {@link SmartLifecycle} base class for virtual-thread polling workers that shut down
 * gracefully via a {@link CountDownLatch} wake signal instead of interrupting in-flight
 * database commits or outbound HTTP deliveries.
 */
public abstract class PollingLifecycleWorker implements SmartLifecycle {

	private static final Duration DEFAULT_STOP_JOIN_TIMEOUT = Duration.ofSeconds(25);

	private final Logger log = LoggerFactory.getLogger(getClass());
	private final String threadName;
	private final Duration stopJoinTimeout;
	private final AtomicBoolean running = new AtomicBoolean(false);
	private final AtomicReference<Thread> workerThread = new AtomicReference<>();
	private final AtomicReference<CountDownLatch> stopSignal = new AtomicReference<>();

	protected PollingLifecycleWorker(String threadName) {
		this(threadName, DEFAULT_STOP_JOIN_TIMEOUT);
	}

	protected PollingLifecycleWorker(String threadName, Duration stopJoinTimeout) {
		this.threadName = Objects.requireNonNull(threadName, "threadName must not be null");
		this.stopJoinTimeout = Objects.requireNonNull(stopJoinTimeout, "stopJoinTimeout must not be null");
	}

	protected abstract boolean isEnabled();

	protected long initialDelayMs() {
		return 0L;
	}

	/**
	 * Executes one polling iteration and returns the delay in milliseconds before the next
	 * iteration (0 or less runs immediately).
	 */
	protected abstract long executeIteration();

	protected long errorBackoffMs() {
		return 0L;
	}

	protected String errorLogMessage() {
		return "Background polling worker error";
	}

	@Override
	public boolean isAutoStartup() {
		return isEnabled();
	}

	@Override
	public void start() {
		if (!isEnabled()) {
			return;
		}
		if (!this.running.compareAndSet(false, true)) {
			return;
		}
		this.stopSignal.set(new CountDownLatch(1));
		Thread thread = Thread.ofVirtual()
				.name(this.threadName)
				.start(this::runLoop);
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
				thread.join(this.stopJoinTimeout);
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
		awaitStopOrDelay(initialDelayMs());
		while (this.running.get()) {
			long nextDelayMs;
			try {
				nextDelayMs = executeIteration();
			}
			catch (RuntimeException ex) {
				if (!this.running.get()) {
					break;
				}
				this.log.warn("{}: {}", errorLogMessage(), ex.getMessage());
				nextDelayMs = errorBackoffMs();
			}

			if (!this.running.get()) {
				break;
			}
			awaitStopOrDelay(nextDelayMs);
		}
	}

	private void awaitStopOrDelay(long millis) {
		if (millis <= 0L || !this.running.get()) {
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
