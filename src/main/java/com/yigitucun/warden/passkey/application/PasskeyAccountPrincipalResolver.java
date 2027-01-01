package com.yigitucun.warden.passkey.application;

import java.util.Optional;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;

/**
 * Outbound SPI port resolving the authenticated Warden account principal and pending MFA state
 * without coupling {@code passkey} to {@code security}.
 */
public interface PasskeyAccountPrincipalResolver {

	Optional<AuthenticatedAccountPrincipal> resolve(@Nullable Authentication authentication);

	boolean hasPendingMfa(HttpServletRequest request);

	record AuthenticatedAccountPrincipal(UUID realmId, UUID userId, String username) {
	}

}
