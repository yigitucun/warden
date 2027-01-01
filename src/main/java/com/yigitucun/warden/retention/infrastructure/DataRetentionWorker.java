package com.yigitucun.warden.retention.infrastructure;

import com.yigitucun.warden.lifecycle.PollingLifecycleWorker;
import com.yigitucun.warden.retention.application.DataRetentionProperties;
import com.yigitucun.warden.retention.application.DataRetentionService;

public class DataRetentionWorker extends PollingLifecycleWorker {

	private final DataRetentionService retentionService;
	private final DataRetentionProperties properties;

	public DataRetentionWorker(DataRetentionService retentionService, DataRetentionProperties properties) {
		super("warden-retention-worker");
		this.retentionService = retentionService;
		this.properties = properties;
	}

	@Override
	protected boolean isEnabled() {
		return this.properties.isEnabled();
	}

	@Override
	protected long initialDelayMs() {
		return this.properties.getInitialDelay().toMillis();
	}

	@Override
	protected long executeIteration() {
		this.retentionService.runCleanup(this::isRunning);
		return this.properties.getInterval().toMillis();
	}

	@Override
	protected long errorBackoffMs() {
		return this.properties.getInterval().toMillis();
	}

	@Override
	protected String errorLogMessage() {
		return "Data retention worker error";
	}

}
