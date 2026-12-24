package com.yigitucun.warden.retention.application;

public record DataRetentionResult(
		int auditLogsDeleted,
		int webhookDeliveriesDeleted,
		int oauth2AuthorizationsDeleted,
		int actionTokensDeleted,
		int userSessionsDeleted,
		int springSessionsDeleted,
		boolean lockAcquired
) {

	public static DataRetentionResult skipped() {
		return new DataRetentionResult(0, 0, 0, 0, 0, 0, false);
	}

	public int totalDeleted() {
		return this.auditLogsDeleted
				+ this.webhookDeliveriesDeleted
				+ this.oauth2AuthorizationsDeleted
				+ this.actionTokensDeleted
				+ this.userSessionsDeleted
				+ this.springSessionsDeleted;
	}

}
