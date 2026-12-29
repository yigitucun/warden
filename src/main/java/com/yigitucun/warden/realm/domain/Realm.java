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

	public boolean isPasswordlessEmailEnabled() {
		return this.passwordlessEmailOtpEnabled || this.passwordlessMagicLinkEnabled;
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
				this.emailMfaEnabled,
				this.emailMfaCodeLength,
				this.emailMfaCodeLifetimeMinutes,
				mfaRequired ? MfaPolicy.ALWAYS : MfaPolicy.NEVER,
				this.subFormat,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
				this.createdAt,
				now
		);
	}

	public Realm withEmailMfaConfig(
			boolean emailMfaEnabled,
			int emailMfaCodeLength,
			int emailMfaCodeLifetimeMinutes,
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
				this.createdAt,
				now
		);
	}

	public Realm withMfaPolicy(MfaPolicy policy, Instant now) {
		MfaPolicy effective = policy != null ? policy : MfaPolicy.NEVER;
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
				this.createdAt,
				now
		);
	}

	public Realm withSubFormat(SubFormat subFormat, Instant now) {
		SubFormat effective = subFormat != null ? subFormat : LEGACY_SUB_FORMAT;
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
				effective,
				this.accessMode,
				this.allowlistEnabled,
				this.emailVerificationLinkEnabled,
				this.emailVerificationCodeEnabled,
				this.passwordlessEmailOtpEnabled,
				this.passwordlessMagicLinkEnabled,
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
		AccessMode effectiveAccessMode = registrationEnabled
				? AccessMode.OPEN
				: (this.accessMode == AccessMode.WAITLIST ? AccessMode.WAITLIST : AccessMode.INVITE_ONLY);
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
				this.createdAt,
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
				this.createdAt,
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
				emailVerificationLinkEnabled,
				emailVerificationCodeEnabled,
				passwordlessEmailOtpEnabled,
				passwordlessMagicLinkEnabled,
				this.createdAt,
				now
		);
	}

}
