package com.yigitucun.warden.security.application;

import java.util.Optional;

import com.yigitucun.warden.passkey.application.PasskeyAccountPrincipalResolver;
import com.yigitucun.warden.security.domain.PendingMfaAuthentication;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component
public class WardenPasskeyAccountPrincipalResolver implements PasskeyAccountPrincipalResolver {

	@Override
	public Optional<AuthenticatedAccountPrincipal> resolve(@Nullable Authentication authentication) {
		if (authentication == null || !authentication.isAuthenticated()) {
			return Optional.empty();
		}
		if (!(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return Optional.empty();
		}
		return Optional.of(new AuthenticatedAccountPrincipal(
				userDetails.getRealmId(),
				userDetails.getUserId(),
				userDetails.getUsername()
		));
	}

	@Override
	public boolean hasPendingMfa(HttpServletRequest request) {
		HttpSession session = request.getSession(false);
		return session != null && session.getAttribute(PendingMfaAuthentication.SESSION_ATTRIBUTE) != null;
	}

}
