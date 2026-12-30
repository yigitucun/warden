package com.yigitucun.warden.realm.domain;

import java.time.Instant;
import java.util.Collection;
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
		boolean emailMfaEnabled,
		int emailMfaCodeLength,
		int emailMfaCodeLifetimeMinutes,
		MfaPolicy mfaPolicy,
		SubFormat subFormat,
		AccessMode accessMode,
		boolean allowlistEnabled,
		boolean emailVerificationLinkEnabled,
		boolean emailVerificationCodeEnabled,
		boolean passwordlessEmailOtpEnabled,
		boolean passwordlessMagicLinkEnabled,
		boolean totpMfaEnabled,
		boolean recoveryCodesEnabled,
		boolean webauthnMfaEnabled,
		boolean trustedDeviceEnabled,
		int trustedDeviceTtlDays,
		int passwordHistoryCount,
		AccountLinkingMode accountLinkingMode,
		boolean allowSelfServiceAccountLinking,
		int deviceCodeTtlSeconds,
		int devicePollingIntervalSeconds,
		boolean homeRealmDiscoveryEnabled,
		Instant createdAt,
		Instant updatedAt
) {

	private static final String ADMIN_ROLE_NAME = "ADMIN";
	private static final String ADMIN_AUTHORITY = "ROLE_ADMIN";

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
	public static final boolean DEFAULT_EMAIL_MFA_ENABLED = false;
	public static final int DEFAULT_EMAIL_MFA_CODE_LENGTH = 6;
	public static final int MIN_EMAIL_MFA_CODE_LENGTH = 4;
	public static final int MAX_EMAIL_MFA_CODE_LENGTH = 10;
	public static final int DEFAULT_EMAIL_MFA_CODE_LIFETIME_MINUTES = 5;
	public static final int MIN_EMAIL_MFA_CODE_LIFETIME_MINUTES = 5;
	public static final int MAX_EMAIL_MFA_CODE_LIFETIME_MINUTES = 60;
	public static final MfaPolicy DEFAULT_MFA_POLICY = MfaPolicy.NEVER;
	public static final SubFormat DEFAULT_NEW_REALM_SUB_FORMAT = SubFormat.UUID;
	public static final SubFormat LEGACY_SUB_FORMAT = SubFormat.USERNAME;
	public static final AccessMode DEFAULT_ACCESS_MODE = AccessMode.INVITE_ONLY;
	public static final boolean DEFAULT_ALLOWLIST_ENABLED = false;
	public static final boolean DEFAULT_EMAIL_VERIFICATION_LINK_ENABLED = true;
	public static final boolean DEFAULT_EMAIL_VERIFICATION_CODE_ENABLED = false;
	public static final boolean DEFAULT_PASSWORDLESS_EMAIL_OTP_ENABLED = false;
	public static final boolean DEFAULT_PASSWORDLESS_MAGIC_LINK_ENABLED = false;
	public static final boolean DEFAULT_TOTP_MFA_ENABLED = true;
	public static final boolean DEFAULT_RECOVERY_CODES_ENABLED = true;
	public static final boolean DEFAULT_WEBAUTHN_MFA_ENABLED = false;
	public static final boolean DEFAULT_TRUSTED_DEVICE_ENABLED = false;
	public static final int DEFAULT_TRUSTED_DEVICE_TTL_DAYS = 30;
	public static final int MIN_TRUSTED_DEVICE_TTL_DAYS = 1;
	public static final int MAX_TRUSTED_DEVICE_TTL_DAYS = 90;
	public static final int DEFAULT_PASSWORD_HISTORY_COUNT = 0;
	public static final int MIN_PASSWORD_HISTORY_COUNT = 0;
	/** Capped at 12 to bound worst-case Argon2 checks (1 current + 12 history = 13) during password change/reset. */
	public static final int MAX_PASSWORD_HISTORY_COUNT = 12;
	public static final AccountLinkingMode DEFAULT_ACCOUNT_LINKING_MODE = AccountLinkingMode.MANUAL_ONLY;
	public static final boolean DEFAULT_ALLOW_SELF_SERVICE_ACCOUNT_LINKING = true;
	public static final int DEFAULT_DEVICE_CODE_TTL_SECONDS = 600;
	public static final int MIN_DEVICE_CODE_TTL_SECONDS = 60;
	public static final int MAX_DEVICE_CODE_TTL_SECONDS = 1800;
	public static final int DEFAULT_DEVICE_POLLING_INTERVAL_SECONDS = 5;
	public static final int MIN_DEVICE_POLLING_INTERVAL_SECONDS = 1;
	public static final int MAX_DEVICE_POLLING_INTERVAL_SECONDS = 60;
	public static final boolean DEFAULT_HOME_REALM_DISCOVERY_ENABLED = false;

	@PersistenceCreator
	public Realm {
		if (emailMfaCodeLength == 0) {
			emailMfaCodeLength = DEFAULT_EMAIL_MFA_CODE_LENGTH;
		}
		if (emailMfaCodeLifetimeMinutes == 0) {
			emailMfaCodeLifetimeMinutes = DEFAULT_EMAIL_MFA_CODE_LIFETIME_MINUTES;
		}
		if (mfaPolicy == null) {
			mfaPolicy = mfaRequired ? MfaPolicy.ALWAYS : MfaPolicy.NEVER;
		}
		if (subFormat == null) {
			subFormat = LEGACY_SUB_FORMAT;
		}
		if (accessMode == null) {
			accessMode = AccessMode.fromRegistrationEnabled(registrationEnabled);
		}
		if (emailVerificationRequired && !emailVerificationLinkEnabled && !emailVerificationCodeEnabled) {
			emailVerificationLinkEnabled = DEFAULT_EMAIL_VERIFICATION_LINK_ENABLED;
		}
		if (trustedDeviceTtlDays == 0) {
			trustedDeviceTtlDays = DEFAULT_TRUSTED_DEVICE_TTL_DAYS;
		}
		if (passwordHistoryCount < 0) {
			passwordHistoryCount = DEFAULT_PASSWORD_HISTORY_COUNT;
		}
		if (accountLinkingMode == null) {
			accountLinkingMode = DEFAULT_ACCOUNT_LINKING_MODE;
		}
		if (deviceCodeTtlSeconds <= 0) {
			deviceCodeTtlSeconds = DEFAULT_DEVICE_CODE_TTL_SECONDS;
		}
		if (devicePollingIntervalSeconds <= 0) {
			devicePollingIntervalSeconds = DEFAULT_DEVICE_POLLING_INTERVAL_SECONDS;
		}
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
			boolean requireNonVerifiableCallbackConfirmation,
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes,
			MfaPolicy mfaPolicy,
			SubFormat subFormat,
			AccessMode accessMode,
			boolean allowlistEnabled,
			boolean emailVerificationLinkEnabled,
			boolean emailVerificationCodeEnabled,
			boolean passwordlessEmailOtpEnabled,
			boolean passwordlessMagicLinkEnabled,
			boolean totpMfaEnabled,
			boolean recoveryCodesEnabled,
			boolean webauthnMfaEnabled,
			boolean trustedDeviceEnabled,
			int trustedDeviceTtlDays,
			int passwordHistoryCount,
			AccountLinkingMode accountLinkingMode,
			boolean allowSelfServiceAccountLinking,
			int deviceCodeTtlSeconds,
			int devicePollingIntervalSeconds,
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
				requireNonVerifiableCallbackConfirmation,
				emailMfaEnabled,
				emailMfaCodeLength,
				emailMfaCodeLifetimeMinutes,
				mfaPolicy,
				subFormat,
				accessMode,
				allowlistEnabled,
				emailVerificationLinkEnabled,
				emailVerificationCodeEnabled,
				passwordlessEmailOtpEnabled,
				passwordlessMagicLinkEnabled,
				totpMfaEnabled,
				recoveryCodesEnabled,
				webauthnMfaEnabled,
				trustedDeviceEnabled,
				trustedDeviceTtlDays,
				passwordHistoryCount,
				accountLinkingMode,
				allowSelfServiceAccountLinking,
				deviceCodeTtlSeconds,
				devicePollingIntervalSeconds,
				DEFAULT_HOME_REALM_DISCOVERY_ENABLED,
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
			boolean passkeysEnabled,
			boolean requireNonVerifiableCallbackConfirmation,
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes,
			MfaPolicy mfaPolicy,
			SubFormat subFormat,
			AccessMode accessMode,
			boolean allowlistEnabled,
			boolean emailVerificationLinkEnabled,
			boolean emailVerificationCodeEnabled,
			boolean passwordlessEmailOtpEnabled,
			boolean passwordlessMagicLinkEnabled,
			boolean totpMfaEnabled,
			boolean recoveryCodesEnabled,
			boolean webauthnMfaEnabled,
			boolean trustedDeviceEnabled,
			int trustedDeviceTtlDays,
			int passwordHistoryCount,
			AccountLinkingMode accountLinkingMode,
			boolean allowSelfServiceAccountLinking,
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
				requireNonVerifiableCallbackConfirmation,
				emailMfaEnabled,
				emailMfaCodeLength,
				emailMfaCodeLifetimeMinutes,
				mfaPolicy,
				subFormat,
				accessMode,
				allowlistEnabled,
				emailVerificationLinkEnabled,
				emailVerificationCodeEnabled,
				passwordlessEmailOtpEnabled,
				passwordlessMagicLinkEnabled,
				totpMfaEnabled,
				recoveryCodesEnabled,
				webauthnMfaEnabled,
				trustedDeviceEnabled,
				trustedDeviceTtlDays,
				passwordHistoryCount,
				accountLinkingMode,
				allowSelfServiceAccountLinking,
				DEFAULT_DEVICE_CODE_TTL_SECONDS,
				DEFAULT_DEVICE_POLLING_INTERVAL_SECONDS,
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
			boolean passkeysEnabled,
			boolean requireNonVerifiableCallbackConfirmation,
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes,
			MfaPolicy mfaPolicy,
			SubFormat subFormat,
			AccessMode accessMode,
			boolean allowlistEnabled,
			boolean emailVerificationLinkEnabled,
			boolean emailVerificationCodeEnabled,
			boolean passwordlessEmailOtpEnabled,
			boolean passwordlessMagicLinkEnabled,
			boolean totpMfaEnabled,
			boolean recoveryCodesEnabled,
			boolean webauthnMfaEnabled,
			boolean trustedDeviceEnabled,
			int trustedDeviceTtlDays,
			int passwordHistoryCount,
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
				requireNonVerifiableCallbackConfirmation,
				emailMfaEnabled,
				emailMfaCodeLength,
				emailMfaCodeLifetimeMinutes,
				mfaPolicy,
				subFormat,
				accessMode,
				allowlistEnabled,
				emailVerificationLinkEnabled,
				emailVerificationCodeEnabled,
				passwordlessEmailOtpEnabled,
				passwordlessMagicLinkEnabled,
				totpMfaEnabled,
				recoveryCodesEnabled,
				webauthnMfaEnabled,
				trustedDeviceEnabled,
				trustedDeviceTtlDays,
				passwordHistoryCount,
				DEFAULT_ACCOUNT_LINKING_MODE,
				DEFAULT_ALLOW_SELF_SERVICE_ACCOUNT_LINKING,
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
			boolean passkeysEnabled,
			boolean requireNonVerifiableCallbackConfirmation,
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes,
			MfaPolicy mfaPolicy,
			SubFormat subFormat,
			AccessMode accessMode,
			boolean allowlistEnabled,
			boolean emailVerificationLinkEnabled,
			boolean emailVerificationCodeEnabled,
			boolean passwordlessEmailOtpEnabled,
			boolean passwordlessMagicLinkEnabled,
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
				requireNonVerifiableCallbackConfirmation,
				emailMfaEnabled,
				emailMfaCodeLength,
				emailMfaCodeLifetimeMinutes,
				mfaPolicy,
				subFormat,
				accessMode,
				allowlistEnabled,
				emailVerificationLinkEnabled,
				emailVerificationCodeEnabled,
				passwordlessEmailOtpEnabled,
				passwordlessMagicLinkEnabled,
				DEFAULT_TOTP_MFA_ENABLED,
				DEFAULT_RECOVERY_CODES_ENABLED,
				DEFAULT_WEBAUTHN_MFA_ENABLED,
				DEFAULT_TRUSTED_DEVICE_ENABLED,
				DEFAULT_TRUSTED_DEVICE_TTL_DAYS,
				DEFAULT_PASSWORD_HISTORY_COUNT,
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
			boolean passkeysEnabled,
			boolean requireNonVerifiableCallbackConfirmation,
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes,
			MfaPolicy mfaPolicy,
			SubFormat subFormat,
			AccessMode accessMode,
			boolean allowlistEnabled,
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
				requireNonVerifiableCallbackConfirmation,
				emailMfaEnabled,
				emailMfaCodeLength,
				emailMfaCodeLifetimeMinutes,
				mfaPolicy,
				subFormat,
				accessMode,
				allowlistEnabled,
				DEFAULT_EMAIL_VERIFICATION_LINK_ENABLED,
				DEFAULT_EMAIL_VERIFICATION_CODE_ENABLED,
				DEFAULT_PASSWORDLESS_EMAIL_OTP_ENABLED,
				DEFAULT_PASSWORDLESS_MAGIC_LINK_ENABLED,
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
			boolean passkeysEnabled,
			boolean requireNonVerifiableCallbackConfirmation,
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes,
			MfaPolicy mfaPolicy,
			SubFormat subFormat,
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
				requireNonVerifiableCallbackConfirmation,
				emailMfaEnabled,
				emailMfaCodeLength,
				emailMfaCodeLifetimeMinutes,
				mfaPolicy,
				subFormat,
				AccessMode.fromRegistrationEnabled(registrationEnabled),
				DEFAULT_ALLOWLIST_ENABLED,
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
			boolean passkeysEnabled,
			boolean requireNonVerifiableCallbackConfirmation,
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes,
			MfaPolicy mfaPolicy,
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
				requireNonVerifiableCallbackConfirmation,
				emailMfaEnabled,
				emailMfaCodeLength,
				emailMfaCodeLifetimeMinutes,
				mfaPolicy,
				LEGACY_SUB_FORMAT,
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
			boolean passkeysEnabled,
			boolean requireNonVerifiableCallbackConfirmation,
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
				requireNonVerifiableCallbackConfirmation,
				DEFAULT_EMAIL_MFA_ENABLED,
				DEFAULT_EMAIL_MFA_CODE_LENGTH,
				DEFAULT_EMAIL_MFA_CODE_LIFETIME_MINUTES,
				mfaRequired ? MfaPolicy.ALWAYS : MfaPolicy.NEVER,
				LEGACY_SUB_FORMAT,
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
		return new Realm(null, name, displayName, true, now, now).withSubFormat(DEFAULT_NEW_REALM_SUB_FORMAT, now);
	}

	public boolean isMaster() {
		return MASTER_NAME.equals(this.name);
	}

	public boolean isMfaAlwaysRequired() {
		return this.mfaPolicy == MfaPolicy.ALWAYS || this.mfaRequired;
	}

	/**
	 * Centralized conditional MFA evaluation across login completion and enforcement filters.
	 */
	public boolean isMfaRequiredForRoles(Collection<String> roleNames) {
		if (isMfaAlwaysRequired()) {
			return true;
		}
		if (this.mfaPolicy == MfaPolicy.ADMINS_ONLY && roleNames != null) {
			return roleNames.stream().anyMatch(role ->
					ADMIN_ROLE_NAME.equals(role) || ADMIN_AUTHORITY.equals(role));
		}
		return false;
	}

	public boolean isWebAuthnMfaUsable() {
		return this.webauthnMfaEnabled && this.passkeysEnabled;
	}

	public boolean hasAnyEnabledMfaStrategy() {
		return this.totpMfaEnabled || this.emailMfaEnabled || isWebAuthnMfaUsable();
	}

	public boolean isPasswordlessEmailEnabled() {
		return this.passwordlessEmailOtpEnabled || this.passwordlessMagicLinkEnabled;
	}

	public Realm withDisplayName(String displayName, Instant now) {
		return copy(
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
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				now
		);
	}

	public Realm withEnabled(boolean enabled, Instant now) {
		return copy(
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
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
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
		MfaPolicy effectivePolicy = mfaRequired
				? MfaPolicy.ALWAYS
				: (this.mfaPolicy == MfaPolicy.ADMINS_ONLY ? MfaPolicy.ADMINS_ONLY : MfaPolicy.NEVER);
		return copy(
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
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				effectivePolicy,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled && passkeysEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				now
		);
	}

	public Realm withEmailMfaConfig(
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes,
			Instant now
	) {
		return copy(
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
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				emailMfaEnabled,
				emailMfaCodeLength,
				emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				now
		);
	}

	public Realm withMfaPolicy(MfaPolicy policy, Instant now) {
		MfaPolicy effective = policy != null ? policy : MfaPolicy.NEVER;
		return copy(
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
				effective == MfaPolicy.ALWAYS,
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				effective,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				now
		);
	}

	public Realm withMfaSettings(
			boolean totpMfaEnabled,
			boolean recoveryCodesEnabled,
			boolean webauthnMfaEnabled,
			boolean trustedDeviceEnabled,
			int trustedDeviceTtlDays,
			MfaPolicy policy,
			Instant now
	) {
		MfaPolicy effective = policy != null ? policy : MfaPolicy.NEVER;
		return copy(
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
				effective == MfaPolicy.ALWAYS,
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				effective,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				totpMfaEnabled,
				recoveryCodesEnabled,
				webauthnMfaEnabled,
				trustedDeviceEnabled,
				trustedDeviceTtlDays,
				this.passwordHistoryCount,
				now
		);
	}

	public Realm withPasswordHistoryCount(int passwordHistoryCount, Instant now) {
		return copy(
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
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				passwordHistoryCount,
				now
		);
	}

	public Realm withSubFormat(SubFormat subFormat, Instant now) {
		SubFormat effective = subFormat != null ? subFormat : LEGACY_SUB_FORMAT;
		return copy(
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
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				effective,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				now
		);
	}

	public Realm withPasskeysEnabled(boolean passkeysEnabled, Instant now) {
		return copy(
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
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled && passkeysEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				now
		);
	}

	public Realm withSelfServiceSettings(
			boolean registrationEnabled,
			boolean emailVerificationRequired,
			boolean passwordResetEnabled,
			Instant now
	) {
		AccessMode effectiveAccessMode = registrationEnabled
				? AccessMode.OPEN
				: (this.accessMode == AccessMode.WAITLIST ? AccessMode.WAITLIST : AccessMode.INVITE_ONLY);
		return copy(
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
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				effectiveAccessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				now
		);
	}

	public Realm withAccessSettings(
			AccessMode accessMode,
			boolean allowlistEnabled,
			Instant now
	) {
		AccessMode effective = accessMode != null ? accessMode : DEFAULT_ACCESS_MODE;
		boolean effectiveRegistration = effective == AccessMode.OPEN;
		return copy(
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
				effectiveRegistration,
				this.emailVerificationRequired,
				this.passwordResetEnabled,
				this.mfaRequired,
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				effective,
				allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				now
		);
	}

	public Realm withEmailAuthSettings(
			boolean emailVerificationLinkEnabled,
			boolean emailVerificationCodeEnabled,
			boolean passwordlessEmailOtpEnabled,
			boolean passwordlessMagicLinkEnabled,
			Instant now
	) {
		return copy(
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
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				emailVerificationLinkEnabled,
				emailVerificationCodeEnabled,
				passwordlessEmailOtpEnabled,
				passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				now
		);
	}

	public Realm withAccountLinkingSettings(
			AccountLinkingMode accountLinkingMode,
			boolean allowSelfServiceAccountLinking,
			Instant now
	) {
		AccountLinkingMode effectiveMode = accountLinkingMode != null ? accountLinkingMode : DEFAULT_ACCOUNT_LINKING_MODE;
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
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				effectiveMode,
				allowSelfServiceAccountLinking,
				this.deviceCodeTtlSeconds,
				this.devicePollingIntervalSeconds,
				this.homeRealmDiscoveryEnabled,
				this.createdAt,
				now
		);
	}

	public Realm withDeviceFlowSettings(
			int deviceCodeTtlSeconds,
			int devicePollingIntervalSeconds,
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
				this.registrationEnabled,
				this.emailVerificationRequired,
				this.passwordResetEnabled,
				this.mfaRequired,
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				this.accountLinkingMode,
				this.allowSelfServiceAccountLinking,
				deviceCodeTtlSeconds,
				devicePollingIntervalSeconds,
				this.homeRealmDiscoveryEnabled,
				this.createdAt,
				now
		);
	}

	public Realm withHomeRealmDiscoveryEnabled(boolean homeRealmDiscoveryEnabled, Instant now) {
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
				this.passkeysEnabled,
				this.requireNonVerifiableCallbackConfirmation,
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				this.mfaPolicy,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.totpMfaEnabled,
				this.recoveryCodesEnabled,
				this.webauthnMfaEnabled,
				this.trustedDeviceEnabled,
				this.trustedDeviceTtlDays,
				this.passwordHistoryCount,
				this.accountLinkingMode,
				this.allowSelfServiceAccountLinking,
				this.deviceCodeTtlSeconds,
				this.devicePollingIntervalSeconds,
				homeRealmDiscoveryEnabled,
				this.createdAt,
				now
		);
	}

	private Realm copy(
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
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes,
			MfaPolicy mfaPolicy,
			SubFormat subFormat,
			AccessMode accessMode,
			boolean allowlistEnabled,
			boolean emailVerificationLinkEnabled,
			boolean emailVerificationCodeEnabled,
			boolean passwordlessEmailOtpEnabled,
			boolean passwordlessMagicLinkEnabled,
			boolean totpMfaEnabled,
			boolean recoveryCodesEnabled,
			boolean webauthnMfaEnabled,
			boolean trustedDeviceEnabled,
			int trustedDeviceTtlDays,
			int passwordHistoryCount,
			Instant now
	) {
		return new Realm(
				this.id,
				this.name,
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
				requireNonVerifiableCallbackConfirmation,
				emailMfaEnabled,
				emailMfaCodeLength,
				emailMfaCodeLifetimeMinutes,
				mfaPolicy,
				subFormat,
				accessMode,
				allowlistEnabled,
				emailVerificationLinkEnabled,
				emailVerificationCodeEnabled,
				passwordlessEmailOtpEnabled,
				passwordlessMagicLinkEnabled,
				totpMfaEnabled,
				recoveryCodesEnabled,
				webauthnMfaEnabled,
				trustedDeviceEnabled,
				trustedDeviceTtlDays,
				passwordHistoryCount,
				this.accountLinkingMode,
				this.allowSelfServiceAccountLinking,
				this.deviceCodeTtlSeconds,
				this.devicePollingIntervalSeconds,
				this.homeRealmDiscoveryEnabled,
				this.createdAt,
				now
		);
	}

}
