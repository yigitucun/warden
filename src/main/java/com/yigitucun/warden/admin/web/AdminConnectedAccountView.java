package com.yigitucun.warden.admin.web;

import java.time.Instant;

public record AdminConnectedAccountView(
		String providerDisplayName,
		String providerType,
		String providerAlias,
		String providerIconName,
		String externalUserId,
		String externalEmail,
		Instant createdAt
) {
}
