package com.yigitucun.warden.admin.web;

import java.time.Instant;
import java.util.UUID;

public record AdminConnectedAccountView(
		UUID id,
		UUID providerId,
		String providerDisplayName,
		String providerType,
		String providerAlias,
		String providerIconName,
		String externalUserId,
		String externalEmail,
		String externalUsername,
		Instant createdAt,
		Instant lastUsedAt,
		boolean lastAuthMethod
) {

	public AdminConnectedAccountView(
			String providerDisplayName,
			String providerType,
			String providerAlias,
			String providerIconName,
			String externalUserId,
			String externalEmail,
			Instant createdAt
	) {
		this(
				null,
				null,
				providerDisplayName,
				providerType,
				providerAlias,
				providerIconName,
				externalUserId,
				externalEmail,
				null,
				createdAt,
				createdAt,
				false
		);
	}

}
