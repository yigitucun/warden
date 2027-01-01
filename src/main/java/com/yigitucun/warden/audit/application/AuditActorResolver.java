package com.yigitucun.warden.audit.application;

import java.util.UUID;

import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;

/**
 * Outbound SPI port allowing the {@code audit} module to extract the acting user's internal ID
 * from a Spring Security {@link Authentication} without depending on {@code security}.
 */
@FunctionalInterface
public interface AuditActorResolver {

	@Nullable UUID resolveActorUserId(@Nullable Authentication authentication);

}
