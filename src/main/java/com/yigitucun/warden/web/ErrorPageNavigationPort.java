package com.yigitucun.warden.web;

import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;

/**
 * Outbound port used by {@link WardenErrorController} to resolve error-page navigation targets
 * without depending on the {@code security} module.
 */
public interface ErrorPageNavigationPort {

	boolean isMasterAdmin(Authentication authentication);

	@Nullable String resolveAccountPath(Authentication authentication);

}
