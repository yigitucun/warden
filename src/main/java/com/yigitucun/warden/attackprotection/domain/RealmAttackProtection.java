package com.yigitucun.warden.attackprotection.domain;

import java.time.Instant;
import java.util.UUID;

public record RealmAttackProtection(
		UUID realmId,
		boolean bruteForceEnabled,
		boolean bruteForceUseCustom,
		int maxFailedAttempts,
		int failureWindowSeconds,
		int lockoutDurationSeconds,
		String bruteForceAllowlist,
		boolean ipThrottleEnabled,
		IpThrottleMode ipThrottleMode,
		boolean ipThrottleUseCustom,
		int ipDistinctUsernamesThreshold,
		int ipMaxFailedAttempts,
		int ipThrottleWindowSeconds,
		int ipBlockDurationSeconds,
		String ipThrottleAllowlist,
		boolean hibpEnabled,
		HibpAction hibpAction,
		boolean hibpProtectSignup,
		boolean hibpProtectPasswordReset,
		boolean hibpProtectPasswordChange,
		HibpMode hibpMode,
		int hibpTimeoutMs,
		boolean hibpFailOpen,
		boolean turnstileEnabled,
		BotDetectionProvider botProvider,
		String turnstileSiteKey,
		String turnstileSecretKeyEncrypted,
		String turnstileIpAllowlist,
		TurnstilePolicy turnstileLoginPolicy,
		TurnstilePolicy turnstileSignupPolicy,
		TurnstilePolicy turnstilePasswordResetPolicy,
		TurnstileMode turnstileMode,
		int turnstileFailureThreshold,
		boolean turnstileProtectLogin,
		boolean turnstileProtectSignup,
		boolean turnstileProtectPasswordReset,
		boolean turnstileFailOpen,
		int altchaDifficulty,
		int altchaChallengeTtlSeconds,
		boolean blockDisposableEmails,
		boolean blockEmailSubaddresses,
		boolean preventUserEnumeration,
		Instant updatedAt
) {

	public static final int MIN_MAX_FAILED_ATTEMPTS = 1;
	public static final int MAX_MAX_FAILED_ATTEMPTS = 100;
	public static final int DEFAULT_MAX_FAILED_ATTEMPTS = 5;

	public static final int MIN_FAILURE_WINDOW_SECONDS = 60;
	public static final int MAX_FAILURE_WINDOW_SECONDS = 86_400;
	public static final int DEFAULT_FAILURE_WINDOW_SECONDS = 900;

	public static final int MIN_LOCKOUT_DURATION_SECONDS = 60;
	public static final int MAX_LOCKOUT_DURATION_SECONDS = 86_400;
	public static final int DEFAULT_LOCKOUT_DURATION_SECONDS = 900;

	public static final int MIN_IP_DISTINCT_USERNAMES_THRESHOLD = 2;
	public static final int MAX_IP_DISTINCT_USERNAMES_THRESHOLD = 1_000;
	public static final int DEFAULT_IP_DISTINCT_USERNAMES_THRESHOLD = 10;

	public static final int MIN_IP_MAX_FAILED_ATTEMPTS = 2;
	public static final int MAX_IP_MAX_FAILED_ATTEMPTS = 10_000;
	public static final int DEFAULT_IP_MAX_FAILED_ATTEMPTS = 20;

	public static final int MIN_IP_THROTTLE_WINDOW_SECONDS = 60;
	public static final int MAX_IP_THROTTLE_WINDOW_SECONDS = 86_400;
	public static final int DEFAULT_IP_THROTTLE_WINDOW_SECONDS = 600;

	public static final int MIN_IP_BLOCK_DURATION_SECONDS = 60;
	public static final int MAX_IP_BLOCK_DURATION_SECONDS = 604_800;
	public static final int DEFAULT_IP_BLOCK_DURATION_SECONDS = 900;

	public static final int MIN_HIBP_TIMEOUT_MS = 200;
	public static final int MAX_HIBP_TIMEOUT_MS = 15_000;
	public static final int DEFAULT_HIBP_TIMEOUT_MS = 2_000;

	public static final int MIN_TURNSTILE_FAILURE_THRESHOLD = 1;
	public static final int MAX_TURNSTILE_FAILURE_THRESHOLD = 100;
	public static final int DEFAULT_TURNSTILE_FAILURE_THRESHOLD = 3;

	public static final int MAX_TURNSTILE_SITE_KEY_LENGTH = 255;

	public static final int MIN_ALTCHA_DIFFICULTY = 1_000;
	public static final int MAX_ALTCHA_DIFFICULTY = 1_000_000;
	public static final int DEFAULT_ALTCHA_DIFFICULTY = 50_000;

	public static final int MIN_ALTCHA_TTL_SECONDS = 30;
	public static final int MAX_ALTCHA_TTL_SECONDS = 1_800;
	public static final int DEFAULT_ALTCHA_TTL_SECONDS = 300;

	public RealmAttackProtection {
		if (botProvider == null) {
			botProvider = BotDetectionProvider.TURNSTILE;
		}
		if (altchaDifficulty <= 0) {
			altchaDifficulty = DEFAULT_ALTCHA_DIFFICULTY;
		}
		if (altchaChallengeTtlSeconds <= 0) {
			altchaChallengeTtlSeconds = DEFAULT_ALTCHA_TTL_SECONDS;
		}
	}

	/**
	 * Backward-compatible constructor for callers predating V43 signup abuse protection.
	 */
	public RealmAttackProtection(
			UUID realmId,
			boolean bruteForceEnabled,
			boolean bruteForceUseCustom,
			int maxFailedAttempts,
			int failureWindowSeconds,
			int lockoutDurationSeconds,
			String bruteForceAllowlist,
			boolean ipThrottleEnabled,
			IpThrottleMode ipThrottleMode,
			boolean ipThrottleUseCustom,
			int ipDistinctUsernamesThreshold,
			int ipMaxFailedAttempts,
			int ipThrottleWindowSeconds,
			int ipBlockDurationSeconds,
			String ipThrottleAllowlist,
			boolean hibpEnabled,
			HibpAction hibpAction,
			boolean hibpProtectSignup,
			boolean hibpProtectPasswordReset,
			boolean hibpProtectPasswordChange,
			HibpMode hibpMode,
			int hibpTimeoutMs,
			boolean hibpFailOpen,
			boolean turnstileEnabled,
			BotDetectionProvider botProvider,
			String turnstileSiteKey,
			String turnstileSecretKeyEncrypted,
			String turnstileIpAllowlist,
			TurnstilePolicy turnstileLoginPolicy,
			TurnstilePolicy turnstileSignupPolicy,
			TurnstilePolicy turnstilePasswordResetPolicy,
			TurnstileMode turnstileMode,
			int turnstileFailureThreshold,
			boolean turnstileProtectLogin,
			boolean turnstileProtectSignup,
			boolean turnstileProtectPasswordReset,
			boolean turnstileFailOpen,
			int altchaDifficulty,
			int altchaChallengeTtlSeconds,
			Instant updatedAt
	) {
		this(
				realmId,
				bruteForceEnabled,
				bruteForceUseCustom,
				maxFailedAttempts,
				failureWindowSeconds,
				lockoutDurationSeconds,
				bruteForceAllowlist,
				ipThrottleEnabled,
				ipThrottleMode,
				ipThrottleUseCustom,
				ipDistinctUsernamesThreshold,
				ipMaxFailedAttempts,
				ipThrottleWindowSeconds,
				ipBlockDurationSeconds,
				ipThrottleAllowlist,
				hibpEnabled,
				hibpAction,
				hibpProtectSignup,
				hibpProtectPasswordReset,
				hibpProtectPasswordChange,
				hibpMode,
				hibpTimeoutMs,
				hibpFailOpen,
				turnstileEnabled,
				botProvider,
				turnstileSiteKey,
				turnstileSecretKeyEncrypted,
				turnstileIpAllowlist,
				turnstileLoginPolicy,
				turnstileSignupPolicy,
				turnstilePasswordResetPolicy,
				turnstileMode,
				turnstileFailureThreshold,
				turnstileProtectLogin,
				turnstileProtectSignup,
				turnstileProtectPasswordReset,
				turnstileFailOpen,
				altchaDifficulty,
				altchaChallengeTtlSeconds,
				false,
				false,
				false,
				updatedAt
		);
	}

	/**
	 * Backward-compatible constructor for callers predating V35 multi-provider bot detection.
	 */
	public RealmAttackProtection(
			UUID realmId,
			boolean bruteForceEnabled,
			boolean bruteForceUseCustom,
			int maxFailedAttempts,
			int failureWindowSeconds,
			int lockoutDurationSeconds,
			String bruteForceAllowlist,
			boolean ipThrottleEnabled,
			IpThrottleMode ipThrottleMode,
			boolean ipThrottleUseCustom,
			int ipDistinctUsernamesThreshold,
			int ipMaxFailedAttempts,
			int ipThrottleWindowSeconds,
			int ipBlockDurationSeconds,
			String ipThrottleAllowlist,
			boolean hibpEnabled,
			HibpAction hibpAction,
			boolean hibpProtectSignup,
			boolean hibpProtectPasswordReset,
			boolean hibpProtectPasswordChange,
			HibpMode hibpMode,
			int hibpTimeoutMs,
			boolean hibpFailOpen,
			boolean turnstileEnabled,
			String turnstileSiteKey,
			String turnstileSecretKeyEncrypted,
			String turnstileIpAllowlist,
			TurnstilePolicy turnstileLoginPolicy,
			TurnstilePolicy turnstileSignupPolicy,
			TurnstilePolicy turnstilePasswordResetPolicy,
			TurnstileMode turnstileMode,
			int turnstileFailureThreshold,
			boolean turnstileProtectLogin,
			boolean turnstileProtectSignup,
			boolean turnstileProtectPasswordReset,
			boolean turnstileFailOpen,
			Instant updatedAt
	) {
		this(
				realmId,
				bruteForceEnabled,
				bruteForceUseCustom,
				maxFailedAttempts,
				failureWindowSeconds,
				lockoutDurationSeconds,
				bruteForceAllowlist,
				ipThrottleEnabled,
				ipThrottleMode,
				ipThrottleUseCustom,
				ipDistinctUsernamesThreshold,
				ipMaxFailedAttempts,
				ipThrottleWindowSeconds,
				ipBlockDurationSeconds,
				ipThrottleAllowlist,
				hibpEnabled,
				hibpAction,
				hibpProtectSignup,
				hibpProtectPasswordReset,
				hibpProtectPasswordChange,
				hibpMode,
				hibpTimeoutMs,
				hibpFailOpen,
				turnstileEnabled,
				BotDetectionProvider.TURNSTILE,
				turnstileSiteKey,
				turnstileSecretKeyEncrypted,
				turnstileIpAllowlist,
				turnstileLoginPolicy,
				turnstileSignupPolicy,
				turnstilePasswordResetPolicy,
				turnstileMode,
				turnstileFailureThreshold,
				turnstileProtectLogin,
				turnstileProtectSignup,
				turnstileProtectPasswordReset,
				turnstileFailOpen,
				DEFAULT_ALTCHA_DIFFICULTY,
				DEFAULT_ALTCHA_TTL_SECONDS,
				updatedAt
		);
	}

	public static RealmAttackProtection defaults(UUID realmId) {
		return new RealmAttackProtection(
				realmId,
				true,
				false,
				DEFAULT_MAX_FAILED_ATTEMPTS,
				DEFAULT_FAILURE_WINDOW_SECONDS,
				DEFAULT_LOCKOUT_DURATION_SECONDS,
				"",
				true,
				IpThrottleMode.ACTIVE,
				false,
				DEFAULT_IP_DISTINCT_USERNAMES_THRESHOLD,
				DEFAULT_IP_MAX_FAILED_ATTEMPTS,
				DEFAULT_IP_THROTTLE_WINDOW_SECONDS,
				DEFAULT_IP_BLOCK_DURATION_SECONDS,
				"",
				false,
				HibpAction.WARN,
				true,
				true,
				true,
				HibpMode.OFF,
				DEFAULT_HIBP_TIMEOUT_MS,
				true,
				false,
				BotDetectionProvider.TURNSTILE,
				null,
				null,
				"",
				TurnstilePolicy.NEVER,
				TurnstilePolicy.NEVER,
				TurnstilePolicy.NEVER,
				TurnstileMode.AFTER_FAILURES,
				DEFAULT_TURNSTILE_FAILURE_THRESHOLD,
				false,
				false,
				false,
				true,
				DEFAULT_ALTCHA_DIFFICULTY,
				DEFAULT_ALTCHA_TTL_SECONDS,
				false,
				false,
				false,
				null
		);
	}

	public int effectiveMaxFailedAttempts() {
		return this.bruteForceUseCustom ? this.maxFailedAttempts : DEFAULT_MAX_FAILED_ATTEMPTS;
	}

	public int effectiveFailureWindowSeconds() {
		return this.bruteForceUseCustom ? this.failureWindowSeconds : DEFAULT_FAILURE_WINDOW_SECONDS;
	}

	public int effectiveLockoutDurationSeconds() {
		return this.bruteForceUseCustom ? this.lockoutDurationSeconds : DEFAULT_LOCKOUT_DURATION_SECONDS;
	}

	public int effectiveIpDistinctUsernamesThreshold() {
		return this.ipThrottleUseCustom ? this.ipDistinctUsernamesThreshold : DEFAULT_IP_DISTINCT_USERNAMES_THRESHOLD;
	}

	public int effectiveIpMaxFailedAttempts() {
		return this.ipThrottleUseCustom ? this.ipMaxFailedAttempts : DEFAULT_IP_MAX_FAILED_ATTEMPTS;
	}

	public int effectiveIpThrottleWindowSeconds() {
		return this.ipThrottleUseCustom ? this.ipThrottleWindowSeconds : DEFAULT_IP_THROTTLE_WINDOW_SECONDS;
	}

	public int effectiveIpBlockDurationSeconds() {
		return this.ipThrottleUseCustom ? this.ipBlockDurationSeconds : DEFAULT_IP_BLOCK_DURATION_SECONDS;
	}

	public boolean hasTurnstileSecret() {
		return this.turnstileSecretKeyEncrypted != null && !this.turnstileSecretKeyEncrypted.isBlank();
	}

	public boolean isBotDetectionConfigured() {
		if (this.botProvider == BotDetectionProvider.ALTCHA) {
			return true;
		}
		return this.turnstileSiteKey != null && !this.turnstileSiteKey.isBlank() && hasTurnstileSecret();
	}

	public boolean isTurnstileConfigured() {
		return isBotDetectionConfigured();
	}

	public TurnstilePolicy turnstilePolicyFor(TurnstileFlow flow) {
		if (flow == null) {
			return TurnstilePolicy.NEVER;
		}
		TurnstilePolicy policy = switch (flow) {
			case LOGIN -> this.turnstileLoginPolicy;
			case SIGNUP -> this.turnstileSignupPolicy;
			case PASSWORD_RESET -> this.turnstilePasswordResetPolicy;
		};
		return policy != null ? policy : TurnstilePolicy.NEVER;
	}

	public boolean hasAnyAfterFailuresPolicy() {
		return this.turnstileLoginPolicy == TurnstilePolicy.AFTER_FAILURES
				|| this.turnstileSignupPolicy == TurnstilePolicy.AFTER_FAILURES
				|| this.turnstilePasswordResetPolicy == TurnstilePolicy.AFTER_FAILURES;
	}

	public boolean isTurnstileProtected(TurnstileFlow flow) {
		return turnstilePolicyFor(flow) != TurnstilePolicy.NEVER;
	}

	public boolean isHibpProtected(HibpFlow flow) {
		if (flow == null) {
			return false;
		}
		return switch (flow) {
			case SIGNUP -> this.hibpProtectSignup;
			case PASSWORD_RESET -> this.hibpProtectPasswordReset;
			case PASSWORD_CHANGE -> this.hibpProtectPasswordChange;
		};
	}

	public RealmAttackProtection withBruteForce(
			boolean bruteForceEnabled,
			boolean bruteForceUseCustom,
			int maxFailedAttempts,
			int failureWindowSeconds,
			int lockoutDurationSeconds,
			String bruteForceAllowlist,
			Instant updatedAt
	) {
		return new RealmAttackProtection(
				this.realmId,
				bruteForceEnabled,
				bruteForceUseCustom,
				maxFailedAttempts,
				failureWindowSeconds,
				lockoutDurationSeconds,
				emptyIfNull(bruteForceAllowlist),
				this.ipThrottleEnabled,
				this.ipThrottleMode,
				this.ipThrottleUseCustom,
				this.ipDistinctUsernamesThreshold,
				this.ipMaxFailedAttempts,
				this.ipThrottleWindowSeconds,
				this.ipBlockDurationSeconds,
				this.ipThrottleAllowlist,
				this.hibpEnabled,
				this.hibpAction,
				this.hibpProtectSignup,
				this.hibpProtectPasswordReset,
				this.hibpProtectPasswordChange,
				this.hibpMode,
				this.hibpTimeoutMs,
				this.hibpFailOpen,
				this.turnstileEnabled,
				this.botProvider,
				this.turnstileSiteKey,
				this.turnstileSecretKeyEncrypted,
				this.turnstileIpAllowlist,
				this.turnstileLoginPolicy,
				this.turnstileSignupPolicy,
				this.turnstilePasswordResetPolicy,
				this.turnstileMode,
				this.turnstileFailureThreshold,
				this.turnstileProtectLogin,
				this.turnstileProtectSignup,
				this.turnstileProtectPasswordReset,
				this.turnstileFailOpen,
				this.altchaDifficulty,
				this.altchaChallengeTtlSeconds,
				this.blockDisposableEmails,
				this.blockEmailSubaddresses,
				this.preventUserEnumeration,
				updatedAt
		);
	}

	public RealmAttackProtection withIpThrottling(
			boolean ipThrottleEnabled,
			IpThrottleMode ipThrottleMode,
			boolean ipThrottleUseCustom,
			int ipDistinctUsernamesThreshold,
			int ipMaxFailedAttempts,
			int ipThrottleWindowSeconds,
			int ipBlockDurationSeconds,
			String ipThrottleAllowlist,
			Instant updatedAt
	) {
		IpThrottleMode safeMode = ipThrottleMode != null ? ipThrottleMode : IpThrottleMode.ACTIVE;
		return new RealmAttackProtection(
				this.realmId,
				this.bruteForceEnabled,
				this.bruteForceUseCustom,
				this.maxFailedAttempts,
				this.failureWindowSeconds,
				this.lockoutDurationSeconds,
				this.bruteForceAllowlist,
				ipThrottleEnabled,
				safeMode,
				ipThrottleUseCustom,
				ipDistinctUsernamesThreshold,
				ipMaxFailedAttempts,
				ipThrottleWindowSeconds,
				ipBlockDurationSeconds,
				emptyIfNull(ipThrottleAllowlist),
				this.hibpEnabled,
				this.hibpAction,
				this.hibpProtectSignup,
				this.hibpProtectPasswordReset,
				this.hibpProtectPasswordChange,
				this.hibpMode,
				this.hibpTimeoutMs,
				this.hibpFailOpen,
				this.turnstileEnabled,
				this.botProvider,
				this.turnstileSiteKey,
				this.turnstileSecretKeyEncrypted,
				this.turnstileIpAllowlist,
				this.turnstileLoginPolicy,
				this.turnstileSignupPolicy,
				this.turnstilePasswordResetPolicy,
				this.turnstileMode,
				this.turnstileFailureThreshold,
				this.turnstileProtectLogin,
				this.turnstileProtectSignup,
				this.turnstileProtectPasswordReset,
				this.turnstileFailOpen,
				this.altchaDifficulty,
				this.altchaChallengeTtlSeconds,
				this.blockDisposableEmails,
				this.blockEmailSubaddresses,
				this.preventUserEnumeration,
				updatedAt
		);
	}

	public RealmAttackProtection withHibp(
			boolean hibpEnabled,
			HibpAction hibpAction,
			boolean hibpProtectSignup,
			boolean hibpProtectPasswordReset,
			boolean hibpProtectPasswordChange,
			int hibpTimeoutMs,
			boolean hibpFailOpen,
			Instant updatedAt
	) {
		HibpAction safeAction = hibpAction != null ? hibpAction : HibpAction.WARN;
		HibpMode syncedMode = deriveLegacyHibpMode(hibpEnabled, safeAction);
		return new RealmAttackProtection(
				this.realmId,
				this.bruteForceEnabled,
				this.bruteForceUseCustom,
				this.maxFailedAttempts,
				this.failureWindowSeconds,
				this.lockoutDurationSeconds,
				this.bruteForceAllowlist,
				this.ipThrottleEnabled,
				this.ipThrottleMode,
				this.ipThrottleUseCustom,
				this.ipDistinctUsernamesThreshold,
				this.ipMaxFailedAttempts,
				this.ipThrottleWindowSeconds,
				this.ipBlockDurationSeconds,
				this.ipThrottleAllowlist,
				hibpEnabled,
				safeAction,
				hibpProtectSignup,
				hibpProtectPasswordReset,
				hibpProtectPasswordChange,
				syncedMode,
				hibpTimeoutMs,
				hibpFailOpen,
				this.turnstileEnabled,
				this.botProvider,
				this.turnstileSiteKey,
				this.turnstileSecretKeyEncrypted,
				this.turnstileIpAllowlist,
				this.turnstileLoginPolicy,
				this.turnstileSignupPolicy,
				this.turnstilePasswordResetPolicy,
				this.turnstileMode,
				this.turnstileFailureThreshold,
				this.turnstileProtectLogin,
				this.turnstileProtectSignup,
				this.turnstileProtectPasswordReset,
				this.turnstileFailOpen,
				this.altchaDifficulty,
				this.altchaChallengeTtlSeconds,
				this.blockDisposableEmails,
				this.blockEmailSubaddresses,
				this.preventUserEnumeration,
				updatedAt
		);
	}

	public RealmAttackProtection withTurnstile(
			boolean turnstileEnabled,
			String turnstileSiteKey,
			String turnstileSecretKeyEncrypted,
			String turnstileIpAllowlist,
			TurnstilePolicy turnstileLoginPolicy,
			TurnstilePolicy turnstileSignupPolicy,
			TurnstilePolicy turnstilePasswordResetPolicy,
			int turnstileFailureThreshold,
			boolean turnstileFailOpen,
			Instant updatedAt
	) {
		return withBotDetection(
				turnstileEnabled,
				BotDetectionProvider.TURNSTILE,
				turnstileSiteKey,
				turnstileSecretKeyEncrypted,
				turnstileIpAllowlist,
				turnstileLoginPolicy,
				turnstileSignupPolicy,
				turnstilePasswordResetPolicy,
				turnstileFailureThreshold,
				turnstileFailOpen,
				this.altchaDifficulty,
				this.altchaChallengeTtlSeconds,
				updatedAt
		);
	}

	public RealmAttackProtection withBotDetection(
			boolean enabled,
			BotDetectionProvider provider,
			String siteKey,
			String secretKeyEncrypted,
			String ipAllowlist,
			TurnstilePolicy loginPolicy,
			TurnstilePolicy signupPolicy,
			TurnstilePolicy passwordResetPolicy,
			int failureThreshold,
			boolean failOpen,
			int altchaDifficulty,
			int altchaChallengeTtlSeconds,
			Instant updatedAt
	) {
		BotDetectionProvider safeProvider = provider != null ? provider : BotDetectionProvider.TURNSTILE;
		TurnstilePolicy safeLogin = loginPolicy != null ? loginPolicy : TurnstilePolicy.NEVER;
		TurnstilePolicy safeSignup = signupPolicy != null ? signupPolicy : TurnstilePolicy.NEVER;
		TurnstilePolicy safeReset = passwordResetPolicy != null ? passwordResetPolicy : TurnstilePolicy.NEVER;
		TurnstileMode syncedMode = deriveLegacyTurnstileMode(safeLogin, safeSignup, safeReset);
		return new RealmAttackProtection(
				this.realmId,
				this.bruteForceEnabled,
				this.bruteForceUseCustom,
				this.maxFailedAttempts,
				this.failureWindowSeconds,
				this.lockoutDurationSeconds,
				this.bruteForceAllowlist,
				this.ipThrottleEnabled,
				this.ipThrottleMode,
				this.ipThrottleUseCustom,
				this.ipDistinctUsernamesThreshold,
				this.ipMaxFailedAttempts,
				this.ipThrottleWindowSeconds,
				this.ipBlockDurationSeconds,
				this.ipThrottleAllowlist,
				this.hibpEnabled,
				this.hibpAction,
				this.hibpProtectSignup,
				this.hibpProtectPasswordReset,
				this.hibpProtectPasswordChange,
				this.hibpMode,
				this.hibpTimeoutMs,
				this.hibpFailOpen,
				enabled,
				safeProvider,
				siteKey,
				secretKeyEncrypted,
				emptyIfNull(ipAllowlist),
				safeLogin,
				safeSignup,
				safeReset,
				syncedMode,
				failureThreshold,
				safeLogin != TurnstilePolicy.NEVER,
				safeSignup != TurnstilePolicy.NEVER,
				safeReset != TurnstilePolicy.NEVER,
				failOpen,
				altchaDifficulty,
				altchaChallengeTtlSeconds,
				this.blockDisposableEmails,
				this.blockEmailSubaddresses,
				this.preventUserEnumeration,
				updatedAt
		);
	}

	public RealmAttackProtection withSignupProtection(
			boolean blockDisposableEmails,
			boolean blockEmailSubaddresses,
			boolean preventUserEnumeration,
			Instant updatedAt
	) {
		return new RealmAttackProtection(
				this.realmId,
				this.bruteForceEnabled,
				this.bruteForceUseCustom,
				this.maxFailedAttempts,
				this.failureWindowSeconds,
				this.lockoutDurationSeconds,
				this.bruteForceAllowlist,
				this.ipThrottleEnabled,
				this.ipThrottleMode,
				this.ipThrottleUseCustom,
				this.ipDistinctUsernamesThreshold,
				this.ipMaxFailedAttempts,
				this.ipThrottleWindowSeconds,
				this.ipBlockDurationSeconds,
				this.ipThrottleAllowlist,
				this.hibpEnabled,
				this.hibpAction,
				this.hibpProtectSignup,
				this.hibpProtectPasswordReset,
				this.hibpProtectPasswordChange,
				this.hibpMode,
				this.hibpTimeoutMs,
				this.hibpFailOpen,
				this.turnstileEnabled,
				this.botProvider,
				this.turnstileSiteKey,
				this.turnstileSecretKeyEncrypted,
				this.turnstileIpAllowlist,
				this.turnstileLoginPolicy,
				this.turnstileSignupPolicy,
				this.turnstilePasswordResetPolicy,
				this.turnstileMode,
				this.turnstileFailureThreshold,
				this.turnstileProtectLogin,
				this.turnstileProtectSignup,
				this.turnstileProtectPasswordReset,
				this.turnstileFailOpen,
				this.altchaDifficulty,
				this.altchaChallengeTtlSeconds,
				blockDisposableEmails,
				blockEmailSubaddresses,
				preventUserEnumeration,
				updatedAt
		);
	}

	private static HibpMode deriveLegacyHibpMode(boolean enabled, HibpAction action) {
		if (!enabled) {
			return HibpMode.OFF;
		}
		return action == HibpAction.BLOCK ? HibpMode.BLOCK : HibpMode.WARN;
	}

	private static TurnstileMode deriveLegacyTurnstileMode(
			TurnstilePolicy loginPolicy,
			TurnstilePolicy signupPolicy,
			TurnstilePolicy resetPolicy
	) {
		boolean anyAlways = loginPolicy == TurnstilePolicy.ALWAYS
				|| signupPolicy == TurnstilePolicy.ALWAYS
				|| resetPolicy == TurnstilePolicy.ALWAYS;
		boolean anyAfterFailures = loginPolicy == TurnstilePolicy.AFTER_FAILURES
				|| signupPolicy == TurnstilePolicy.AFTER_FAILURES
				|| resetPolicy == TurnstilePolicy.AFTER_FAILURES;
		return (anyAlways && !anyAfterFailures) ? TurnstileMode.ALWAYS : TurnstileMode.AFTER_FAILURES;
	}

	private static String emptyIfNull(String value) {
		return value != null ? value : "";
	}

	@Override
	public String toString() {
		return "RealmAttackProtection[realmId=" + this.realmId
				+ ", bruteForceEnabled=" + this.bruteForceEnabled
				+ ", bruteForceUseCustom=" + this.bruteForceUseCustom
				+ ", maxFailedAttempts=" + this.maxFailedAttempts
				+ ", failureWindowSeconds=" + this.failureWindowSeconds
				+ ", lockoutDurationSeconds=" + this.lockoutDurationSeconds
				+ ", ipThrottleEnabled=" + this.ipThrottleEnabled
				+ ", ipThrottleMode=" + this.ipThrottleMode
				+ ", ipThrottleUseCustom=" + this.ipThrottleUseCustom
				+ ", ipDistinctUsernamesThreshold=" + this.ipDistinctUsernamesThreshold
				+ ", ipMaxFailedAttempts=" + this.ipMaxFailedAttempts
				+ ", ipThrottleWindowSeconds=" + this.ipThrottleWindowSeconds
				+ ", ipBlockDurationSeconds=" + this.ipBlockDurationSeconds
				+ ", hibpEnabled=" + this.hibpEnabled
				+ ", hibpAction=" + this.hibpAction
				+ ", hibpProtectSignup=" + this.hibpProtectSignup
				+ ", hibpProtectPasswordReset=" + this.hibpProtectPasswordReset
				+ ", hibpProtectPasswordChange=" + this.hibpProtectPasswordChange
				+ ", hibpMode=" + this.hibpMode
				+ ", hibpTimeoutMs=" + this.hibpTimeoutMs
				+ ", hibpFailOpen=" + this.hibpFailOpen
				+ ", turnstileEnabled=" + this.turnstileEnabled
				+ ", botProvider=" + this.botProvider
				+ ", turnstileSiteKey=" + this.turnstileSiteKey
				+ ", turnstileSecretKeyEncrypted=" + (hasTurnstileSecret() ? "[REDACTED]" : "null")
				+ ", turnstileLoginPolicy=" + this.turnstileLoginPolicy
				+ ", turnstileSignupPolicy=" + this.turnstileSignupPolicy
				+ ", turnstilePasswordResetPolicy=" + this.turnstilePasswordResetPolicy
				+ ", turnstileFailureThreshold=" + this.turnstileFailureThreshold
				+ ", turnstileFailOpen=" + this.turnstileFailOpen
				+ ", altchaDifficulty=" + this.altchaDifficulty
				+ ", altchaChallengeTtlSeconds=" + this.altchaChallengeTtlSeconds
				+ ", blockDisposableEmails=" + this.blockDisposableEmails
				+ ", blockEmailSubaddresses=" + this.blockEmailSubaddresses
				+ ", preventUserEnumeration=" + this.preventUserEnumeration
				+ ", updatedAt=" + this.updatedAt
				+ "]";
	}

}
