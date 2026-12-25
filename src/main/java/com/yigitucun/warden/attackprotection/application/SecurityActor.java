package com.yigitucun.warden.attackprotection.application;

import java.util.UUID;

public record SecurityActor(
		UUID userId,
		String username,
		String ipAddress,
		String userAgent
) {

	public static SecurityActor ofUsername(String username) {
		String safeUsername = username != null && !username.isBlank() ? username.trim() : null;
		return new SecurityActor(null, safeUsername, null, null);
	}

	public String displayName() {
		return this.username != null && !this.username.isBlank() ? this.username : "system";
	}

}
