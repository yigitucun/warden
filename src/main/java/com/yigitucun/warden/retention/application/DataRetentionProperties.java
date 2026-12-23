package com.yigitucun.warden.retention.application;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "warden.retention")
public class DataRetentionProperties {

	private boolean enabled = true;
	private Duration interval = Duration.ofHours(6);
	private Duration initialDelay = Duration.ofMinutes(5);
	private int batchSize = 1000;
	private Duration auditLogMaxAge = Duration.ofDays(90);
	private Duration webhookDeliveryMaxAge = Duration.ofDays(30);
	private Duration oauth2AuthorizationGracePeriod = Duration.ofDays(7);
	private Duration actionTokenGracePeriod = Duration.ofDays(7);
	private Duration userSessionMaxAge = Duration.ofDays(30);

	public boolean isEnabled() {
		return this.enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public Duration getInterval() {
		return this.interval;
	}

	public void setInterval(Duration interval) {
		this.interval = interval != null && !interval.isNegative() && !interval.isZero()
				? interval
				: Duration.ofHours(6);
	}

	public Duration getInitialDelay() {
		return this.initialDelay;
	}

	public void setInitialDelay(Duration initialDelay) {
		this.initialDelay = initialDelay != null && !initialDelay.isNegative()
				? initialDelay
				: Duration.ofMinutes(5);
	}

	public int getBatchSize() {
		return this.batchSize;
	}

	public void setBatchSize(int batchSize) {
		this.batchSize = Math.max(1, batchSize);
	}

	public Duration getAuditLogMaxAge() {
		return this.auditLogMaxAge;
	}

	public void setAuditLogMaxAge(Duration auditLogMaxAge) {
		this.auditLogMaxAge = auditLogMaxAge;
	}

	public Duration getWebhookDeliveryMaxAge() {
		return this.webhookDeliveryMaxAge;
	}

	public void setWebhookDeliveryMaxAge(Duration webhookDeliveryMaxAge) {
		this.webhookDeliveryMaxAge = webhookDeliveryMaxAge;
	}

	public Duration getOauth2AuthorizationGracePeriod() {
		return this.oauth2AuthorizationGracePeriod;
	}

	public void setOauth2AuthorizationGracePeriod(Duration oauth2AuthorizationGracePeriod) {
		this.oauth2AuthorizationGracePeriod = oauth2AuthorizationGracePeriod;
	}

	public Duration getActionTokenGracePeriod() {
		return this.actionTokenGracePeriod;
	}

	public void setActionTokenGracePeriod(Duration actionTokenGracePeriod) {
		this.actionTokenGracePeriod = actionTokenGracePeriod;
	}

	public Duration getUserSessionMaxAge() {
		return this.userSessionMaxAge;
	}

	public void setUserSessionMaxAge(Duration userSessionMaxAge) {
		this.userSessionMaxAge = userSessionMaxAge;
	}

}
