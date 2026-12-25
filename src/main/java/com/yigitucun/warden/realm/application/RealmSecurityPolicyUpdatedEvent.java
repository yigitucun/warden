package com.yigitucun.warden.realm.application;

import java.util.UUID;

public record RealmSecurityPolicyUpdatedEvent(
		UUID realmId,
		boolean bruteForceEnabled,
		int maxLoginFailures,
		int lockoutDurationSeconds
) {
}
