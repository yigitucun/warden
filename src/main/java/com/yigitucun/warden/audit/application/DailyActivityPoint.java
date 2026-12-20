package com.yigitucun.warden.audit.application;

import java.time.LocalDate;

public record DailyActivityPoint(
		LocalDate date,
		long dailyActiveUsers,
		long successfulLogins,
		long signups,
		long failedLogins
) {
}
