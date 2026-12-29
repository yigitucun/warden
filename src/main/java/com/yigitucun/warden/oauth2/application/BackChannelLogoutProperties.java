package com.yigitucun.warden.oauth2.application;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "warden.oidc.backchannel-logout")
public class BackChannelLogoutProperties {

	private boolean enabled = true;
	private boolean allowInsecureTargets = false;
	private int maxAttempts = 5;
	private long pollIntervalMs = 2_000L;
	private int batchSize = 10;
	private int maxConcurrency = 8;
	private int tokenTtlSeconds = 120;
	private long connectTimeoutMs = 3_000L;
	private long readTimeoutMs = 5_000L;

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

	public int getTokenTtlSeconds() {
		return this.tokenTtlSeconds;
	}

	public void setTokenTtlSeconds(int tokenTtlSeconds) {
		this.tokenTtlSeconds = Math.clamp(tokenTtlSeconds, 30, 600);
	}

	public long getConnectTimeoutMs() {
		return this.connectTimeoutMs;
	}

	public void setConnectTimeoutMs(long connectTimeoutMs) {
		this.connectTimeoutMs = Math.clamp(connectTimeoutMs, 250L, 15_000L);
	}

	public long getReadTimeoutMs() {
		return this.readTimeoutMs;
	}

	public void setReadTimeoutMs(long readTimeoutMs) {
		this.readTimeoutMs = Math.clamp(readTimeoutMs, 250L, 30_000L);
	}

	public Duration connectTimeout() {
		return Duration.ofMillis(this.connectTimeoutMs);
	}

	public Duration readTimeout() {
		return Duration.ofMillis(this.readTimeoutMs);
	}

}
