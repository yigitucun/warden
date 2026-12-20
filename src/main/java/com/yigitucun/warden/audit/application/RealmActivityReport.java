package com.yigitucun.warden.audit.application;

import java.util.List;

public record RealmActivityReport(
		ActivityRange range,
		List<DailyActivityPoint> dailyPoints,
		long totalDailyActiveUsers,
		long totalSuccessfulLogins,
		long totalSignups,
		long totalFailedLogins
) {
}
