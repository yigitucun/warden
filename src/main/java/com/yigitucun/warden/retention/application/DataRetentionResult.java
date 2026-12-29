package com.yigitucun.warden.retention.application;

public record DataRetentionResult(
		int auditLogsDeleted,
		int webhookDeliveriesDeleted,
		int oauth2AuthorizationsDeleted,
		int oauth2RefreshTokenHistoryDeleted,
		int actionTokensDeleted,
		int userSessionsDeleted,
		int springSessionsDeleted,
		int securityIpBlocksDeleted,
		int securityMetricBucketsDeleted,
		int securityAlertsDeleted,
		boolean lockAcquired
) {

	public DataRetentionResult(
			int auditLogsDeleted,
			int webhookDeliveriesDeleted,
			int oauth2AuthorizationsDeleted,
			int actionTokensDeleted,
			int userSessionsDeleted,
			int springSessionsDeleted,
			int securityIpBlocksDeleted,
			int securityMetricBucketsDeleted,
			int securityAlertsDeleted,
			boolean lockAcquired
	) {
		this(
				auditLogsDeleted,
				webhookDeliveriesDeleted,
				oauth2AuthorizationsDeleted,
				0,
				actionTokensDeleted,
				userSessionsDeleted,
				springSessionsDeleted,
				securityIpBlocksDeleted,
				securityMetricBucketsDeleted,
				securityAlertsDeleted,
				lockAcquired
		);
	}

	public DataRetentionResult(
			int auditLogsDeleted,
			int webhookDeliveriesDeleted,
			int oauth2AuthorizationsDeleted,
			int actionTokensDeleted,
			int userSessionsDeleted,
			int springSessionsDeleted,
			boolean lockAcquired
	) {
		this(
				auditLogsDeleted,
				webhookDeliveriesDeleted,
				oauth2AuthorizationsDeleted,
				0,
				actionTokensDeleted,
				userSessionsDeleted,
				springSessionsDeleted,
				0,
				0,
				0,
				lockAcquired
		);
	}

	public static DataRetentionResult skipped() {
		return new DataRetentionResult(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, false);
	}

	public int totalDeleted() {
		return this.auditLogsDeleted
				+ this.webhookDeliveriesDeleted
				+ this.oauth2AuthorizationsDeleted
				+ this.oauth2RefreshTokenHistoryDeleted
				+ this.actionTokensDeleted
				+ this.userSessionsDeleted
				+ this.springSessionsDeleted
				+ this.securityIpBlocksDeleted
				+ this.securityMetricBucketsDeleted
				+ this.securityAlertsDeleted;
	}

}
