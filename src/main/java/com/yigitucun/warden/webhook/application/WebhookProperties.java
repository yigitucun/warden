package com.yigitucun.warden.webhook.application;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "warden.webhooks")
public class WebhookProperties {

	private boolean enabled = true;
	private boolean allowInsecureTargets = false;
	private int maxAttempts = 5;
	private long pollIntervalMs = 2_000L;
	private int batchSize = 10;
	private int maxConcurrency = 8;

	public boolean isEnabled() {
		return this.enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public boolean isAllowInsecureTargets() {
		return this.allowInsecureTargets;
	}

	public void setAllowInsecureTargets(boolean allowInsecureTargets) {
		this.allowInsecureTargets = allowInsecureTargets;
	}

	public int getMaxAttempts() {
		return this.maxAttempts;
	}

	public void setMaxAttempts(int maxAttempts) {
		this.maxAttempts = Math.max(1, maxAttempts);
	}

	public long getPollIntervalMs() {
		return this.pollIntervalMs;
	}

	public void setPollIntervalMs(long pollIntervalMs) {
		this.pollIntervalMs = Math.max(50L, pollIntervalMs);
	}

	public int getBatchSize() {
		return this.batchSize;
	}

	public void setBatchSize(int batchSize) {
		this.batchSize = Math.clamp(batchSize, 1, 100);
	}

	public int getMaxConcurrency() {
		return this.maxConcurrency;
	}

	public void setMaxConcurrency(int maxConcurrency) {
		this.maxConcurrency = Math.clamp(maxConcurrency, 1, 32);
	}

}
