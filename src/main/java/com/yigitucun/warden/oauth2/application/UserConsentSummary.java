package com.yigitucun.warden.oauth2.application;

import java.util.List;
import java.util.UUID;

public record UserConsentSummary(
		UUID registeredClientId,
		String clientId,
		String clientName,
		List<String> scopes
) {

	public UserConsentSummary {
		scopes = scopes == null ? List.of() : List.copyOf(scopes);
	}

}
