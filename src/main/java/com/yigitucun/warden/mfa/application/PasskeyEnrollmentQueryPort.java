package com.yigitucun.warden.mfa.application;

import java.util.UUID;

/**
 * Outbound SPI port querying whether a user has any enrolled passkeys in a realm without
 * coupling {@code mfa} to {@code passkey}.
 */
@FunctionalInterface
public interface PasskeyEnrollmentQueryPort {

	boolean hasPasskeys(UUID realmId, UUID userId);

}
