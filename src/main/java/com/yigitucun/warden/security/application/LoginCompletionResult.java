package com.yigitucun.warden.security.application;

import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;

public record LoginCompletionResult(
		Status status,
		String targetUrl,
		@Nullable Authentication authentication,
		boolean externalRedirect
) {

	public LoginCompletionResult(
			Status status,
			String targetUrl,
			@Nullable Authentication authentication
	) {
		this(status, targetUrl, authentication, false);
	}

	public enum Status {
		AUTHENTICATED,
		MFA_REQUIRED,
		MFA_ENROLLMENT_REQUIRED,
		DENIED
	}

	public boolean isMfaPending() {
		return this.status == Status.MFA_REQUIRED;
	}

	public boolean isDenied() {
		return this.status == Status.DENIED;
	}

}
