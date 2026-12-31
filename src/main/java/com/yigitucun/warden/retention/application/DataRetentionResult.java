package com.yigitucun.warden.retention.application;

public record DataRetentionResult(
		int auditLogsDeleted,
		int webhookDeliveriesDeleted,
		int backchannelLogoutDeliveriesDeleted,
		int oauth2AuthorizationsDeleted,
		int oauth2RefreshTokenHistoryDeleted,
		int oauth2ClientAssertionJtisDeleted,
		int actionTokensDeleted,
		int passwordlessChallengesDeleted,
		int emailMfaChallengesDeleted,
		int altchaConsumedChallengesDeleted,
		int trustedDevicesDeleted,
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
			int backchannelLogoutDeliveriesDeleted,
			int oauth2AuthorizationsDeleted,
			int oauth2RefreshTokenHistoryDeleted,
			int oauth2ClientAssertionJtisDeleted,
			int actionTokensDeleted,
			int passwordlessChallengesDeleted,
			int trustedDevicesDeleted,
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
				backchannelLogoutDeliveriesDeleted,
				oauth2AuthorizationsDeleted,
				oauth2RefreshTokenHistoryDeleted,
				oauth2ClientAssertionJtisDeleted,
				actionTokensDeleted,
				passwordlessChallengesDeleted,
				0,
				0,
				trustedDevicesDeleted,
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
			int backchannelLogoutDeliveriesDeleted,
			int oauth2AuthorizationsDeleted,
			int oauth2RefreshTokenHistoryDeleted,
			int actionTokensDeleted,
			int passwordlessChallengesDeleted,
			int trustedDevicesDeleted,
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
				backchannelLogoutDeliveriesDeleted,
				oauth2AuthorizationsDeleted,
				oauth2RefreshTokenHistoryDeleted,
				0,
				actionTokensDeleted,
				passwordlessChallengesDeleted,
				0,
				0,
				trustedDevicesDeleted,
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
			int oauth2RefreshTokenHistoryDeleted,
			int actionTokensDeleted,
			int passwordlessChallengesDeleted,
			int trustedDevicesDeleted,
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
				0,
				oauth2AuthorizationsDeleted,
				oauth2RefreshTokenHistoryDeleted,
				0,
				actionTokensDeleted,
				passwordlessChallengesDeleted,
				0,
				0,
				trustedDevicesDeleted,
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
			int oauth2RefreshTokenHistoryDeleted,
			int actionTokensDeleted,
			int passwordlessChallengesDeleted,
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
				oauth2RefreshTokenHistoryDeleted,
				actionTokensDeleted,
				passwordlessChallengesDeleted,
				0,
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
			int oauth2RefreshTokenHistoryDeleted,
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
				oauth2RefreshTokenHistoryDeleted,
				actionTokensDeleted,
				0,
				0,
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
				0,
				0,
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
				0,
				0,
				userSessionsDeleted,
				springSessionsDeleted,
				0,
				0,
				0,
				lockAcquired
		);
	}

	public static DataRetentionResult skipped() {
		return new DataRetentionResult(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, false);
	}

	public int totalDeleted() {
		return this.auditLogsDeleted
				+ this.webhookDeliveriesDeleted
				+ this.backchannelLogoutDeliveriesDeleted
				+ this.oauth2AuthorizationsDeleted
				+ this.oauth2RefreshTokenHistoryDeleted
				+ this.oauth2ClientAssertionJtisDeleted
				+ this.actionTokensDeleted
				+ this.passwordlessChallengesDeleted
				+ this.emailMfaChallengesDeleted
				+ this.altchaConsumedChallengesDeleted
				+ this.trustedDevicesDeleted
				+ this.userSessionsDeleted
				+ this.springSessionsDeleted
				+ this.securityIpBlocksDeleted
				+ this.securityMetricBucketsDeleted
				+ this.securityAlertsDeleted;
	}

}
