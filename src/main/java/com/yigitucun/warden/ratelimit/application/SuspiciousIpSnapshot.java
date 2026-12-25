package com.yigitucun.warden.ratelimit.application;

public record SuspiciousIpSnapshot(int totalFailedAttempts, int distinctUsernames) {

	public static final SuspiciousIpSnapshot EMPTY = new SuspiciousIpSnapshot(0, 0);

}
