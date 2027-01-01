package com.yigitucun.warden.webhook.infrastructure;

import com.yigitucun.warden.lifecycle.PollingLifecycleWorker;
import com.yigitucun.warden.webhook.application.WebhookDeliveryService;
import com.yigitucun.warden.webhook.application.WebhookProperties;

public class WebhookDeliveryWorker extends PollingLifecycleWorker {

	private final WebhookDeliveryService deliveryService;
	private final WebhookProperties properties;

	public WebhookDeliveryWorker(WebhookDeliveryService deliveryService, WebhookProperties properties) {
		super("warden-webhook-worker");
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
		return "Webhook delivery worker error";
	}

}
