package com.yigitucun.warden.retention.application;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "warden.retention")
public class DataRetentionProperties {

	private boolean enabled = true;
	private Duration interval = Duration.ofHours(6);
	private Duration initialDelay = Duration.ofMinutes(5);
	private int batchSize = 1000;
	private Duration maxRunDuration = Duration.ofSeconds(30);
	private Duration auditLogMaxAge = Duration.ofDays(90);
	private Duration webhookDeliveryMaxAge = Duration.ofDays(30);
	private Duration webhookDeliveryStalePendingMaxAge = Duration.ofDays(30);
	private Duration backchannelLogoutDeliveryMaxAge = Duration.ofDays(30);
	private Duration backchannelLogoutDeliveryStalePendingMaxAge = Duration.ofDays(30);
	private Duration oauth2AuthorizationGracePeriod = Duration.ofDays(7);
	private Duration actionTokenGracePeriod = Duration.ofDays(7);
	private Duration userSessionMaxAge = Duration.ofDays(30);
	private boolean springSessionEnabled = true;
	private Duration securityMetricBucketMaxAge = Duration.ofDays(90);
	private Duration securityResolvedAlertMaxAge = Duration.ofDays(90);
	private boolean securityIpBlockCleanupEnabled = true;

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

	public Duration getMaxRunDuration() {
		return this.maxRunDuration;
	}

	public void setMaxRunDuration(Duration maxRunDuration) {
		this.maxRunDuration = maxRunDuration != null && !maxRunDuration.isNegative() && !maxRunDuration.isZero()
				? maxRunDuration
				: Duration.ofSeconds(30);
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

	public Duration getWebhookDeliveryStalePendingMaxAge() {
		return this.webhookDeliveryStalePendingMaxAge;
	}

	public void setWebhookDeliveryStalePendingMaxAge(Duration webhookDeliveryStalePendingMaxAge) {
		this.webhookDeliveryStalePendingMaxAge = webhookDeliveryStalePendingMaxAge;
	}

	public Duration getBackchannelLogoutDeliveryMaxAge() {
		return this.backchannelLogoutDeliveryMaxAge;
	}

	public void setBackchannelLogoutDeliveryMaxAge(Duration backchannelLogoutDeliveryMaxAge) {
		this.backchannelLogoutDeliveryMaxAge = backchannelLogoutDeliveryMaxAge;
	}

	public Duration getBackchannelLogoutDeliveryStalePendingMaxAge() {
		return this.backchannelLogoutDeliveryStalePendingMaxAge;
	}

	public void setBackchannelLogoutDeliveryStalePendingMaxAge(Duration backchannelLogoutDeliveryStalePendingMaxAge) {
		this.backchannelLogoutDeliveryStalePendingMaxAge = backchannelLogoutDeliveryStalePendingMaxAge;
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

	public boolean isSpringSessionEnabled() {
		return this.springSessionEnabled;
	}

	public void setSpringSessionEnabled(boolean springSessionEnabled) {
		this.springSessionEnabled = springSessionEnabled;
	}

	public Duration getSecurityMetricBucketMaxAge() {
		return this.securityMetricBucketMaxAge;
	}

	public void setSecurityMetricBucketMaxAge(Duration securityMetricBucketMaxAge) {
		this.securityMetricBucketMaxAge = securityMetricBucketMaxAge;
	}

	public Duration getSecurityResolvedAlertMaxAge() {
		return this.securityResolvedAlertMaxAge;
	}

	public void setSecurityResolvedAlertMaxAge(Duration securityResolvedAlertMaxAge) {
		this.securityResolvedAlertMaxAge = securityResolvedAlertMaxAge;
	}

	public boolean isSecurityIpBlockCleanupEnabled() {
		return this.securityIpBlockCleanupEnabled;
	}

	public void setSecurityIpBlockCleanupEnabled(boolean securityIpBlockCleanupEnabled) {
		this.securityIpBlockCleanupEnabled = securityIpBlockCleanupEnabled;
	}

}
