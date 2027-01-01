package com.yigitucun.warden.security.application;

import java.util.UUID;

import com.yigitucun.warden.audit.application.AuditActorResolver;
import com.yigitucun.warden.security.domain.WardenUserDetails;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component
public class WardenAuditActorResolver implements AuditActorResolver {

	@Override
	public @Nullable UUID resolveActorUserId(@Nullable Authentication authentication) {
		if (authentication != null && authentication.getPrincipal() instanceof WardenUserDetails userDetails) {
			return userDetails.getUserId();
		}
		return null;
	}

}
