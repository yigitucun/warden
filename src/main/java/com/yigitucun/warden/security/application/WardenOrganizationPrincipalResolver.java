package com.yigitucun.warden.security.application;

import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.organization.application.OrganizationPrincipalResolver;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component
public class WardenOrganizationPrincipalResolver implements OrganizationPrincipalResolver {

	@Override
	public Optional<UUID> resolveAuthenticatedUserId(@Nullable Authentication authentication, UUID realmId) {
		if (authentication == null || !authentication.isAuthenticated() || realmId == null) {
			return Optional.empty();
		}
		if (!(authentication.getPrincipal() instanceof WardenUserDetails userDetails)) {
			return Optional.empty();
		}
		return realmId.equals(userDetails.getRealmId())
				? Optional.of(userDetails.getUserId())
				: Optional.empty();
	}

}
