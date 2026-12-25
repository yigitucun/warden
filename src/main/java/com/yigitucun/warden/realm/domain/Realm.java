package com.yigitucun.warden.realm.domain;

import java.time.Instant;
import java.util.UUID;

import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.relational.core.mapping.Table;

@Table("realms")
public record Realm(
		@Id UUID id,
		String name,
		String displayName,
		boolean enabled,
		int passwordMinLength,
		boolean passwordRequireUppercase,
		boolean passwordRequireLowercase,
		boolean passwordRequireDigit,
		boolean passwordRequireSpecial,
		boolean bruteForceEnabled,
		int maxLoginFailures,
		int lockoutDurationSeconds,
		boolean registrationEnabled,
		boolean emailVerificationRequired,
		boolean passwordResetEnabled,
		boolean mfaRequired,
		boolean passkeysEnabled,
		boolean requireNonVerifiableCallbackConfirmation,
		Instant createdAt,
		Instant updatedAt
) {

	public static final String MASTER_NAME = "master";

	public static final int DEFAULT_PASSWORD_MIN_LENGTH = 8;
	public static final int MIN_PASSWORD_MIN_LENGTH = 8;
	public static final int MAX_PASSWORD_MIN_LENGTH = 128;

	public static final boolean DEFAULT_BRUTE_FORCE_ENABLED = true;
	public static final int DEFAULT_MAX_LOGIN_FAILURES = 5;
	public static final int MIN_MAX_LOGIN_FAILURES = 1;
	public static final int MAX_MAX_LOGIN_FAILURES = 100;

	public static final int DEFAULT_LOCKOUT_DURATION_SECONDS = 900;
	public static final int MIN_LOCKOUT_DURATION_SECONDS = 60;
	public static final int MAX_LOCKOUT_DURATION_SECONDS = 86400;

	public static final boolean DEFAULT_REGISTRATION_ENABLED = false;
	public static final boolean DEFAULT_EMAIL_VERIFICATION_REQUIRED = false;
	public static final boolean DEFAULT_PASSWORD_RESET_ENABLED = true;
	public static final boolean DEFAULT_MFA_REQUIRED = false;
	public static final boolean DEFAULT_PASSKEYS_ENABLED = true;
	public static final boolean DEFAULT_REQUIRE_NON_VERIFIABLE_CALLBACK_CONFIRMATION = false;

	@PersistenceCreator
	public Realm {
	}

	public Realm(
			UUID id,
			String name,
			String displayName,
			boolean enabled,
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			boolean registrationEnabled,
			boolean emailVerificationRequired,
			boolean passwordResetEnabled,
			boolean mfaRequired,
			boolean passkeysEnabled,
			Instant createdAt,
			Instant updatedAt
	) {
		this(
				id,
				name,
				displayName,
				enabled,
				passwordMinLength,
				passwordRequireUppercase,
				passwordRequireLowercase,
				passwordRequireDigit,
				passwordRequireSpecial,
				bruteForceEnabled,
				maxLoginFailures,
				lockoutDurationSeconds,
				registrationEnabled,
				emailVerificationRequired,
				passwordResetEnabled,
				mfaRequired,
				passkeysEnabled,
				DEFAULT_REQUIRE_NON_VERIFIABLE_CALLBACK_CONFIRMATION,
				createdAt,
				updatedAt
		);
	}

	public Realm(
			UUID id,
			String name,
			String displayName,
			boolean enabled,
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			boolean registrationEnabled,
			boolean emailVerificationRequired,
			boolean passwordResetEnabled,
			boolean mfaRequired,
			Instant createdAt,
			Instant updatedAt
	) {
		this(
				id,
				name,
				displayName,
				enabled,
				passwordMinLength,
				passwordRequireUppercase,
				passwordRequireLowercase,
				passwordRequireDigit,
				passwordRequireSpecial,
				bruteForceEnabled,
				maxLoginFailures,
				lockoutDurationSeconds,
				registrationEnabled,
				emailVerificationRequired,
				passwordResetEnabled,
				mfaRequired,
				DEFAULT_PASSKEYS_ENABLED,
				createdAt,
				updatedAt
		);
	}

	public Realm(
			UUID id,
			String name,
			String displayName,
			boolean enabled,
			Instant createdAt,
			Instant updatedAt
	) {
		this(
				id,
				name,
				displayName,
				enabled,
				DEFAULT_PASSWORD_MIN_LENGTH,
				false,
				false,
				false,
				false,
				DEFAULT_BRUTE_FORCE_ENABLED,
				DEFAULT_MAX_LOGIN_FAILURES,
				DEFAULT_LOCKOUT_DURATION_SECONDS,
				DEFAULT_REGISTRATION_ENABLED,
				DEFAULT_EMAIL_VERIFICATION_REQUIRED,
				DEFAULT_PASSWORD_RESET_ENABLED,
				DEFAULT_MFA_REQUIRED,
				DEFAULT_PASSKEYS_ENABLED,
				createdAt,
				updatedAt
		);
	}

	public Realm(
			UUID id,
			String name,
			String displayName,
			boolean enabled,
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			Instant createdAt,
			Instant updatedAt
	) {
		this(
				id,
				name,
				displayName,
				enabled,
				passwordMinLength,
				passwordRequireUppercase,
				passwordRequireLowercase,
				passwordRequireDigit,
				passwordRequireSpecial,
				bruteForceEnabled,
				maxLoginFailures,
				lockoutDurationSeconds,
				DEFAULT_REGISTRATION_ENABLED,
				DEFAULT_EMAIL_VERIFICATION_REQUIRED,
				DEFAULT_PASSWORD_RESET_ENABLED,
				DEFAULT_MFA_REQUIRED,
				DEFAULT_PASSKEYS_ENABLED,
				createdAt,
				updatedAt
		);
	}

	public static Realm create(String name, String displayName, Instant now) {
		return new Realm(null, name, displayName, true, now, now);
	}

	public boolean isMaster() {
		return MASTER_NAME.equals(this.name);
	}

	public Realm withDisplayName(String displayName, Instant now) {
		return new Realm(
				this.id,
				this.name,
				displayName,
				this.enabled,
				this.passwordMinLength,
				this.passwordRequireUppercase,
				this.passwordRequireLowercase,
				this.passwordRequireDigit,
				this.passwordRequireSpecial,
				this.bruteForceEnabled,
				this.maxLoginFailures,
				this.lockoutDurationSeconds,
				this.registrationEnabled,
				this.emailVerificationRequired,
				this.passwordResetEnabled,
				this.mfaRequired,
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.createdAt,
				now
		);
	}

	public Realm withEnabled(boolean enabled, Instant now) {
		return new Realm(
				this.id,
				this.name,
				this.displayName,
				enabled,
				this.passwordMinLength,
				this.passwordRequireUppercase,
				this.passwordRequireLowercase,
				this.passwordRequireDigit,
				this.passwordRequireSpecial,
				this.bruteForceEnabled,
				this.maxLoginFailures,
				this.lockoutDurationSeconds,
				this.registrationEnabled,
				this.emailVerificationRequired,
				this.passwordResetEnabled,
				this.mfaRequired,
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.createdAt,
				now
		);
	}

	public Realm withSecurityPolicy(
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			boolean mfaRequired,
			Instant now
	) {
		return withSecurityPolicy(
				passwordMinLength,
				passwordRequireUppercase,
				passwordRequireLowercase,
				passwordRequireDigit,
				passwordRequireSpecial,
				bruteForceEnabled,
				maxLoginFailures,
				lockoutDurationSeconds,
				mfaRequired,
				this.passkeysEnabled,
				now
		);
	}

	public Realm withSecurityPolicy(
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			boolean mfaRequired,
			boolean passkeysEnabled,
			Instant now
	) {
		return withSecurityPolicy(
				passwordMinLength,
				passwordRequireUppercase,
				passwordRequireLowercase,
				passwordRequireDigit,
				passwordRequireSpecial,
				bruteForceEnabled,
				maxLoginFailures,
				lockoutDurationSeconds,
				mfaRequired,
				passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				now
		);
	}

	public Realm withSecurityPolicy(
			int passwordMinLength,
			boolean passwordRequireUppercase,
			boolean passwordRequireLowercase,
			boolean passwordRequireDigit,
			boolean passwordRequireSpecial,
			boolean bruteForceEnabled,
			int maxLoginFailures,
			int lockoutDurationSeconds,
			boolean mfaRequired,
			boolean passkeysEnabled,
			boolean requireNonVerifiableCallbackConfirmation,
			Instant now
	) {
		return new Realm(
				this.id,
				this.name,
				this.displayName,
				this.enabled,
				passwordMinLength,
				passwordRequireUppercase,
				passwordRequireLowercase,
				passwordRequireDigit,
				passwordRequireSpecial,
				bruteForceEnabled,
				maxLoginFailures,
				lockoutDurationSeconds,
				this.registrationEnabled,
				this.emailVerificationRequired,
				this.passwordResetEnabled,
				mfaRequired,
				passkeysEnabled,
				requireNonVerifiableCallbackConfirmation,
				this.createdAt,
				now
		);
	}

	public Realm withPasskeysEnabled(boolean passkeysEnabled, Instant now) {
		return new Realm(
				this.id,
				this.name,
				this.displayName,
				this.enabled,
				this.passwordMinLength,
				this.passwordRequireUppercase,
				this.passwordRequireLowercase,
				this.passwordRequireDigit,
				this.passwordRequireSpecial,
				this.bruteForceEnabled,
				this.maxLoginFailures,
				this.lockoutDurationSeconds,
				this.registrationEnabled,
				this.emailVerificationRequired,
				this.passwordResetEnabled,
				this.mfaRequired,
				passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.createdAt,
				now
		);
	}

	public Realm withSelfServiceSettings(
			boolean registrationEnabled,
			boolean emailVerificationRequired,
			boolean passwordResetEnabled,
			Instant now
	) {
		return new Realm(
				this.id,
				this.name,
				this.displayName,
				this.enabled,
				this.passwordMinLength,
				this.passwordRequireUppercase,
				this.passwordRequireLowercase,
				this.passwordRequireDigit,
				this.passwordRequireSpecial,
				this.bruteForceEnabled,
				this.maxLoginFailures,
				this.lockoutDurationSeconds,
				registrationEnabled,
				emailVerificationRequired,
				passwordResetEnabled,
				this.mfaRequired,
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.createdAt,
				now
		);
	}

}
