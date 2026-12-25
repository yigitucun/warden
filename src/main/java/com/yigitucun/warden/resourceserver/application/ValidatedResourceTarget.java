package com.yigitucun.warden.resourceserver.application;

import java.util.List;
import java.util.Set;

import org.jspecify.annotations.Nullable;

public record ValidatedResourceTarget(
		List<String> audiences,
		Set<String> allowedApiScopes,
		@Nullable Integer minAccessTokenTtlSeconds
) {

	public ValidatedResourceTarget {
		audiences = audiences == null ? List.of() : List.copyOf(audiences);
		allowedApiScopes = allowedApiScopes == null ? Set.of() : Set.copyOf(allowedApiScopes);
	}

}
