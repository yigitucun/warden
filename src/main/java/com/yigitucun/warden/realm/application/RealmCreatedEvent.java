package com.yigitucun.warden.realm.application;

import java.util.UUID;

public record RealmCreatedEvent(
		UUID realmId,
		boolean bruteForceEnabled,
		int maxLoginFailures,
		int lockoutDurationSeconds
) {
}
