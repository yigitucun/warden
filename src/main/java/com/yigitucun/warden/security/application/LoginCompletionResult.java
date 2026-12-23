package com.yigitucun.warden.security.application;

import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;

public record LoginCompletionResult(
		Status status,
		String targetUrl,
		@Nullable Authentication authentication
) {

	public enum Status {
		AUTHENTICATED,
		MFA_REQUIRED,
		MFA_ENROLLMENT_REQUIRED
	}

	public boolean isMfaPending() {
		return this.status == Status.MFA_REQUIRED;
	}

}
