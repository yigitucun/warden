package com.yigitucun.warden.idp.application;

import java.util.Optional;
import java.util.UUID;

import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;

/**
 * Outbound SPI port resolving the authenticated Warden principal without coupling {@code idp}
 * to {@code security}.
 */
@FunctionalInterface
public interface IdpPrincipalResolver {

	Optional<AuthenticatedPrincipal> resolve(@Nullable Authentication authentication);

	record AuthenticatedPrincipal(UUID realmId, UUID userId) {
	}

}
