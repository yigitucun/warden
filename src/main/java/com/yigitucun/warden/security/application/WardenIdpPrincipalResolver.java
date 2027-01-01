package com.yigitucun.warden.security.application;

import java.util.Optional;

import com.yigitucun.warden.idp.application.IdpPrincipalResolver;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component
public class WardenIdpPrincipalResolver implements IdpPrincipalResolver {

	@Override
	public Optional<AuthenticatedPrincipal> resolve(@Nullable Authentication authentication) {
		if (authentication == null || !authentication.isAuthenticated()) {
			return Optional.empty();
		}
		if (!(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return Optional.empty();
		}
		return Optional.of(new AuthenticatedPrincipal(userDetails.getRealmId(), userDetails.getUserId()));
	}

}
