package com.yigitucun.warden.oauth2.infrastructure;

import com.yigitucun.warden.lifecycle.PollingLifecycleWorker;
import com.yigitucun.warden.oauth2.application.BackChannelLogoutProperties;
import com.yigitucun.warden.oauth2.application.BackChannelLogoutService;

public class BackChannelLogoutWorker extends PollingLifecycleWorker {

	private final BackChannelLogoutService deliveryService;
	private final BackChannelLogoutProperties properties;

	public BackChannelLogoutWorker(
			BackChannelLogoutService deliveryService,
			BackChannelLogoutProperties properties
	) {
		super("warden-oidc-backchannel-logout-worker");
		this.deliveryService = deliveryService;
		this.properties = properties;
	}

	@Override
	protected boolean isEnabled() {
		return this.properties.isEnabled();
	}

	@Override
	protected long executeIteration() {
		int processed = this.deliveryService.processDueBatch();
		this.deliveryService.refreshBacklogMetricsIfDue();
		return processed < this.properties.getBatchSize() ? this.properties.getPollIntervalMs() : 0L;
	}

	@Override
	protected long errorBackoffMs() {
		return this.properties.getPollIntervalMs();
	}

	@Override
	protected String errorLogMessage() {
		return "Back-channel logout delivery worker error";
	}

}
