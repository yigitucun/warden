package com.yigitucun.warden.mfa.application;

import java.util.UUID;

import com.yigitucun.warden.realm.domain.Realm;
import org.jspecify.annotations.Nullable;

/**
 * Outbound SPI port evaluating whether MFA is mandatory for a user within a realm without
 * coupling {@code mfa} to {@code security}.
 */
@FunctionalInterface
public interface MfaPolicyEvaluationPort {

	boolean isMfaRequiredForUser(Realm realm, @Nullable UUID userId);

}
