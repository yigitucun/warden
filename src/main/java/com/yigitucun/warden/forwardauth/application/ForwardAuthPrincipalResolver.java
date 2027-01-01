package com.yigitucun.warden.forwardauth.application;

import java.util.Optional;
import java.util.UUID;

import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;

/**
 * Outbound SPI port resolving the authenticated Warden user ID within the requested realm without
 * coupling the {@code forwardauth} module to {@code security}.
 */
@FunctionalInterface
public interface ForwardAuthPrincipalResolver {

	Optional<UUID> resolveAuthenticatedUserId(@Nullable Authentication authentication, UUID realmId);

}
