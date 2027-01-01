package com.yigitucun.warden.passkey.application;

import java.util.UUID;

import com.yigitucun.warden.realm.domain.Realm;
import org.jspecify.annotations.Nullable;

/**
 * Outbound SPI port evaluating whether MFA is mandatory for a user within a realm without
 * coupling {@code passkey} to {@code security}.
 */
@FunctionalInterface
public interface PasskeyMfaPolicyPort {

	boolean isMfaRequiredForUser(Realm realm, @Nullable UUID userId);

}
