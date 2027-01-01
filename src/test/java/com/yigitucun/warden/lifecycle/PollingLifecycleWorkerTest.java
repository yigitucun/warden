package com.yigitucun.warden.lifecycle;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PollingLifecycleWorkerTest {

	@Test
	void stopWaitsForInFlightIterationWithoutInterruptingIt() throws Exception {
		CountDownLatch iterationStarted = new CountDownLatch(1);
		CountDownLatch allowIterationFinish = new CountDownLatch(1);
		AtomicBoolean interruptedDuringWork = new AtomicBoolean(false);
		AtomicBoolean workCompleted = new AtomicBoolean(false);

		PollingLifecycleWorker worker = new PollingLifecycleWorker("test-graceful-worker", Duration.ofSeconds(3)) {
			@Override
			protected boolean isEnabled() {
				return true;
			}

			@Override
			protected long executeIteration() {
				iterationStarted.countDown();
				try {
					allowIterationFinish.await(2, TimeUnit.SECONDS);
				}
				catch (InterruptedException ex) {
					interruptedDuringWork.set(true);
					Thread.currentThread().interrupt();
				}
				if (Thread.currentThread().isInterrupted()) {
					interruptedDuringWork.set(true);
				}
				workCompleted.set(true);
				return 60_000L;
			}
		};

		worker.start();
		assertThat(iterationStarted.await(2, TimeUnit.SECONDS)).isTrue();

		Thread stopper = Thread.ofVirtual().start(worker::stop);
		// Give stop() a moment to run and block in thread.join(...)
		Thread.sleep(80);
		assertThat(worker.isRunning()).isFalse();
		assertThat(workCompleted.get()).isFalse();

		allowIterationFinish.countDown();
		stopper.join(2_000);

		assertThat(workCompleted.get()).isTrue();
		assertThat(interruptedDuringWork.get()).isFalse();
	}

	@Test
	void stopWakesIdleInitialDelayImmediatelyViaCountDownLatch() {
		AtomicInteger runs = new AtomicInteger(0);
		PollingLifecycleWorker worker = new PollingLifecycleWorker("test-delay-worker", Duration.ofSeconds(3)) {
			@Override
			protected boolean isEnabled() {
				return true;
			}

			@Override
			protected long initialDelayMs() {
				return 60_000L;
			}

			@Override
			protected long executeIteration() {
				runs.incrementAndGet();
				return 60_000L;
			}
		};

		worker.start();
		long startNanos = System.nanoTime();
		worker.stop();
		long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);

		assertThat(worker.isRunning()).isFalse();
		assertThat(runs.get()).isZero();
		assertThat(elapsedMs).isLessThan(1_000L);
	}

	@Test
	void exceptionInIterationTriggersBackoffAndContinuesRunning() throws Exception {
		CountDownLatch secondAttempt = new CountDownLatch(1);
		AtomicInteger attempts = new AtomicInteger(0);
		PollingLifecycleWorker worker = new PollingLifecycleWorker("test-error-worker", Duration.ofSeconds(3)) {
			@Override
			protected boolean isEnabled() {
				return true;
			}

			@Override
			protected long executeIteration() {
				if (attempts.incrementAndGet() == 1) {
					throw new IllegalStateException("Transient DB error");
				}
				secondAttempt.countDown();
				return 60_000L;
			}

			@Override
			protected long errorBackoffMs() {
				return 30L;
			}
		};

		try {
			worker.start();
			assertThat(secondAttempt.await(2, TimeUnit.SECONDS)).isTrue();
			assertThat(attempts.get()).isGreaterThanOrEqualTo(2);
		}
		finally {
			worker.stop();
		}
	}

}
