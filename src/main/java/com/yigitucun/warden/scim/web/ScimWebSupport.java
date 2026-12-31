package com.yigitucun.warden.scim.web;

import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.domain.ScimPrincipal;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;

final class ScimWebSupport {

	private ScimWebSupport() {
	}

	static ScimPrincipal requirePrincipal(@Nullable Authentication authentication) {
		if (authentication == null || !authentication.isAuthenticated()
				|| !(authentication.getPrincipal() instanceof ScimPrincipal principal)) {
			throw ScimException.unauthorized("Authentication is required to access this SCIM resource.");
		}
		return principal;
	}

}
