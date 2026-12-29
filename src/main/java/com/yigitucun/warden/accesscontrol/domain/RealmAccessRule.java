package com.yigitucun.warden.accesscontrol.domain;

import java.time.Instant;
import java.util.UUID;

public record RealmAccessRule(
		UUID id,
		UUID realmId,
		AccessRuleType ruleType,
		AccessRuleMatchType matchType,
		String value,
		String reason,
		Instant createdAt
) {

	public static final int MAX_REASON_LENGTH = 500;

}
