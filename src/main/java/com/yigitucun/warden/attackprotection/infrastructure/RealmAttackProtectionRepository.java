package com.yigitucun.warden.attackprotection.infrastructure;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider;
import com.yigitucun.warden.attackprotection.domain.HibpAction;
import com.yigitucun.warden.attackprotection.domain.HibpMode;
import com.yigitucun.warden.attackprotection.domain.IpThrottleMode;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.TurnstileMode;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RealmAttackProtectionRepository {

	private final JdbcClient jdbcClient;

	public RealmAttackProtectionRepository(JdbcClient jdbcClient) {
		this.jdbcClient = jdbcClient;
	}

	public Optional<RealmAttackProtection> findByRealmId(UUID realmId) {
		return this.jdbcClient.sql("""
				SELECT realm_id,
				       brute_force_enabled, brute_force_use_custom,
				       max_failed_attempts, failure_window_seconds, lockout_duration_seconds,
				       brute_force_allowlist,
				       ip_throttle_enabled, ip_throttle_mode, ip_throttle_use_custom,
				       ip_distinct_usernames_threshold, ip_max_failed_attempts,
				       ip_throttle_window_seconds, ip_block_duration_seconds,
				       ip_throttle_allowlist,
				       hibp_enabled, hibp_action,
				       hibp_protect_signup, hibp_protect_password_reset, hibp_protect_password_change,
				       hibp_mode, hibp_timeout_ms, hibp_fail_open,
				       turnstile_enabled, bot_provider, turnstile_site_key, turnstile_secret_key_encrypted,
				       turnstile_ip_allowlist,
				       turnstile_login_policy, turnstile_signup_policy, turnstile_password_reset_policy,
				       turnstile_mode, turnstile_failure_threshold,
				       turnstile_protect_login, turnstile_protect_signup, turnstile_protect_password_reset,
				       turnstile_fail_open, altcha_difficulty, altcha_challenge_ttl_seconds,
				       block_disposable_emails, block_email_subaddresses, prevent_user_enumeration, updated_at
				FROM realm_attack_protection
				WHERE realm_id = :realmId
				""")
				.param("realmId", realmId)
				.query(RealmAttackProtectionRepository::mapRow)
				.optional();
	}

	public void insertDefaultIfAbsent(
			UUID realmId,
			boolean bruteForceEnabled,
			int maxFailedAttempts,
			int lockoutDurationSeconds,
			Instant updatedAt
	) {
		boolean bruteForceUseCustom = maxFailedAttempts != RealmAttackProtection.DEFAULT_MAX_FAILED_ATTEMPTS
				|| lockoutDurationSeconds != RealmAttackProtection.DEFAULT_LOCKOUT_DURATION_SECONDS;
		this.jdbcClient.sql("""
				INSERT INTO realm_attack_protection (
				    realm_id, brute_force_enabled, brute_force_use_custom,
				    max_failed_attempts, failure_window_seconds, lockout_duration_seconds, updated_at
				)
				VALUES (
				    :realmId, :bruteForceEnabled, :bruteForceUseCustom,
				    :maxFailedAttempts, :failureWindowSeconds, :lockoutDurationSeconds, :updatedAt
				)
				ON CONFLICT (realm_id) DO NOTHING
				""")
				.param("realmId", realmId)
				.param("bruteForceEnabled", bruteForceEnabled)
				.param("bruteForceUseCustom", bruteForceUseCustom)
				.param("maxFailedAttempts", maxFailedAttempts)
				.param("failureWindowSeconds", lockoutDurationSeconds)
				.param("lockoutDurationSeconds", lockoutDurationSeconds)
				.param("updatedAt", Timestamp.from(updatedAt))
				.update();
	}

	public RealmAttackProtection save(RealmAttackProtection settings) {
		this.jdbcClient.sql("""
				INSERT INTO realm_attack_protection (
				    realm_id,
				    brute_force_enabled, brute_force_use_custom,
				    max_failed_attempts, failure_window_seconds, lockout_duration_seconds,
				    brute_force_allowlist,
				    ip_throttle_enabled, ip_throttle_mode, ip_throttle_use_custom,
				    ip_distinct_usernames_threshold, ip_max_failed_attempts,
				    ip_throttle_window_seconds, ip_block_duration_seconds,
				    ip_throttle_allowlist,
				    hibp_enabled, hibp_action,
				    hibp_protect_signup, hibp_protect_password_reset, hibp_protect_password_change,
				    hibp_mode, hibp_timeout_ms, hibp_fail_open,
				    turnstile_enabled, bot_provider, turnstile_site_key, turnstile_secret_key_encrypted,
				    turnstile_ip_allowlist,
				    turnstile_login_policy, turnstile_signup_policy, turnstile_password_reset_policy,
				    turnstile_mode, turnstile_failure_threshold,
				    turnstile_protect_login, turnstile_protect_signup, turnstile_protect_password_reset,
				    turnstile_fail_open, altcha_difficulty, altcha_challenge_ttl_seconds,
				    block_disposable_emails, block_email_subaddresses, prevent_user_enumeration, updated_at
				)
				VALUES (
				    :realmId,
				    :bruteForceEnabled, :bruteForceUseCustom,
				    :maxFailedAttempts, :failureWindowSeconds, :lockoutDurationSeconds,
				    :bruteForceAllowlist,
				    :ipThrottleEnabled, :ipThrottleMode, :ipThrottleUseCustom,
				    :ipDistinctUsernamesThreshold, :ipMaxFailedAttempts,
				    :ipThrottleWindowSeconds, :ipBlockDurationSeconds,
				    :ipThrottleAllowlist,
				    :hibpEnabled, :hibpAction,
				    :hibpProtectSignup, :hibpProtectPasswordReset, :hibpProtectPasswordChange,
				    :hibpMode, :hibpTimeoutMs, :hibpFailOpen,
				    :turnstileEnabled, :botProvider, :turnstileSiteKey, :turnstileSecretKeyEncrypted,
				    :turnstileIpAllowlist,
				    :turnstileLoginPolicy, :turnstileSignupPolicy, :turnstilePasswordResetPolicy,
				    :turnstileMode, :turnstileFailureThreshold,
				    :turnstileProtectLogin, :turnstileProtectSignup, :turnstileProtectPasswordReset,
				    :turnstileFailOpen, :altchaDifficulty, :altchaChallengeTtlSeconds,
				    :blockDisposableEmails, :blockEmailSubaddresses, :preventUserEnumeration, :updatedAt
				)
				ON CONFLICT (realm_id) DO UPDATE SET
				    brute_force_enabled = EXCLUDED.brute_force_enabled,
				    brute_force_use_custom = EXCLUDED.brute_force_use_custom,
				    max_failed_attempts = EXCLUDED.max_failed_attempts,
				    failure_window_seconds = EXCLUDED.failure_window_seconds,
				    lockout_duration_seconds = EXCLUDED.lockout_duration_seconds,
				    brute_force_allowlist = EXCLUDED.brute_force_allowlist,
				    ip_throttle_enabled = EXCLUDED.ip_throttle_enabled,
				    ip_throttle_mode = EXCLUDED.ip_throttle_mode,
				    ip_throttle_use_custom = EXCLUDED.ip_throttle_use_custom,
				    ip_distinct_usernames_threshold = EXCLUDED.ip_distinct_usernames_threshold,
				    ip_max_failed_attempts = EXCLUDED.ip_max_failed_attempts,
				    ip_throttle_window_seconds = EXCLUDED.ip_throttle_window_seconds,
				    ip_block_duration_seconds = EXCLUDED.ip_block_duration_seconds,
				    ip_throttle_allowlist = EXCLUDED.ip_throttle_allowlist,
				    hibp_enabled = EXCLUDED.hibp_enabled,
				    hibp_action = EXCLUDED.hibp_action,
				    hibp_protect_signup = EXCLUDED.hibp_protect_signup,
				    hibp_protect_password_reset = EXCLUDED.hibp_protect_password_reset,
				    hibp_protect_password_change = EXCLUDED.hibp_protect_password_change,
				    hibp_mode = EXCLUDED.hibp_mode,
				    hibp_timeout_ms = EXCLUDED.hibp_timeout_ms,
				    hibp_fail_open = EXCLUDED.hibp_fail_open,
				    turnstile_enabled = EXCLUDED.turnstile_enabled,
				    bot_provider = EXCLUDED.bot_provider,
				    turnstile_site_key = EXCLUDED.turnstile_site_key,
				    turnstile_secret_key_encrypted = EXCLUDED.turnstile_secret_key_encrypted,
				    turnstile_ip_allowlist = EXCLUDED.turnstile_ip_allowlist,
				    turnstile_login_policy = EXCLUDED.turnstile_login_policy,
				    turnstile_signup_policy = EXCLUDED.turnstile_signup_policy,
				    turnstile_password_reset_policy = EXCLUDED.turnstile_password_reset_policy,
				    turnstile_mode = EXCLUDED.turnstile_mode,
				    turnstile_failure_threshold = EXCLUDED.turnstile_failure_threshold,
				    turnstile_protect_login = EXCLUDED.turnstile_protect_login,
				    turnstile_protect_signup = EXCLUDED.turnstile_protect_signup,
				    turnstile_protect_password_reset = EXCLUDED.turnstile_protect_password_reset,
				    turnstile_fail_open = EXCLUDED.turnstile_fail_open,
				    altcha_difficulty = EXCLUDED.altcha_difficulty,
				    altcha_challenge_ttl_seconds = EXCLUDED.altcha_challenge_ttl_seconds,
				    block_disposable_emails = EXCLUDED.block_disposable_emails,
				    block_email_subaddresses = EXCLUDED.block_email_subaddresses,
				    prevent_user_enumeration = EXCLUDED.prevent_user_enumeration,
				    updated_at = EXCLUDED.updated_at
				""")
				.param("realmId", settings.realmId())
				.param("bruteForceEnabled", settings.bruteForceEnabled())
				.param("bruteForceUseCustom", settings.bruteForceUseCustom())
				.param("maxFailedAttempts", settings.maxFailedAttempts())
				.param("failureWindowSeconds", settings.failureWindowSeconds())
				.param("lockoutDurationSeconds", settings.lockoutDurationSeconds())
				.param("bruteForceAllowlist", emptyIfNull(settings.bruteForceAllowlist()))
				.param("ipThrottleEnabled", settings.ipThrottleEnabled())
				.param("ipThrottleMode", settings.ipThrottleMode().name())
				.param("ipThrottleUseCustom", settings.ipThrottleUseCustom())
				.param("ipDistinctUsernamesThreshold", settings.ipDistinctUsernamesThreshold())
				.param("ipMaxFailedAttempts", settings.ipMaxFailedAttempts())
				.param("ipThrottleWindowSeconds", settings.ipThrottleWindowSeconds())
				.param("ipBlockDurationSeconds", settings.ipBlockDurationSeconds())
				.param("ipThrottleAllowlist", emptyIfNull(settings.ipThrottleAllowlist()))
				.param("hibpEnabled", settings.hibpEnabled())
				.param("hibpAction", settings.hibpAction().name())
				.param("hibpProtectSignup", settings.hibpProtectSignup())
				.param("hibpProtectPasswordReset", settings.hibpProtectPasswordReset())
				.param("hibpProtectPasswordChange", settings.hibpProtectPasswordChange())
				.param("hibpMode", settings.hibpMode().name())
				.param("hibpTimeoutMs", settings.hibpTimeoutMs())
				.param("hibpFailOpen", settings.hibpFailOpen())
				.param("turnstileEnabled", settings.turnstileEnabled())
				.param("botProvider", settings.botProvider().name())
				.param("turnstileSiteKey", settings.turnstileSiteKey())
				.param("turnstileSecretKeyEncrypted", settings.turnstileSecretKeyEncrypted())
				.param("turnstileIpAllowlist", emptyIfNull(settings.turnstileIpAllowlist()))
				.param("turnstileLoginPolicy", settings.turnstileLoginPolicy().name())
				.param("turnstileSignupPolicy", settings.turnstileSignupPolicy().name())
				.param("turnstilePasswordResetPolicy", settings.turnstilePasswordResetPolicy().name())
				.param("turnstileMode", settings.turnstileMode().name())
				.param("turnstileFailureThreshold", settings.turnstileFailureThreshold())
				.param("turnstileProtectLogin", settings.turnstileProtectLogin())
				.param("turnstileProtectSignup", settings.turnstileProtectSignup())
				.param("turnstileProtectPasswordReset", settings.turnstileProtectPasswordReset())
				.param("turnstileFailOpen", settings.turnstileFailOpen())
				.param("altchaDifficulty", settings.altchaDifficulty())
				.param("altchaChallengeTtlSeconds", settings.altchaChallengeTtlSeconds())
				.param("blockDisposableEmails", settings.blockDisposableEmails())
				.param("blockEmailSubaddresses", settings.blockEmailSubaddresses())
				.param("preventUserEnumeration", settings.preventUserEnumeration())
				.param("updatedAt", Timestamp.from(settings.updatedAt()))
				.update();
		return settings;
	}

	private static RealmAttackProtection mapRow(ResultSet rs, int rowNum) throws SQLException {
		Timestamp updatedAt = rs.getTimestamp("updated_at");
		return new RealmAttackProtection(
				rs.getObject("realm_id", UUID.class),
				rs.getBoolean("brute_force_enabled"),
				rs.getBoolean("brute_force_use_custom"),
				rs.getInt("max_failed_attempts"),
				rs.getInt("failure_window_seconds"),
				rs.getInt("lockout_duration_seconds"),
				emptyIfNull(rs.getString("brute_force_allowlist")),
				rs.getBoolean("ip_throttle_enabled"),
				IpThrottleMode.parse(rs.getString("ip_throttle_mode")),
				rs.getBoolean("ip_throttle_use_custom"),
				rs.getInt("ip_distinct_usernames_threshold"),
				rs.getInt("ip_max_failed_attempts"),
				rs.getInt("ip_throttle_window_seconds"),
				rs.getInt("ip_block_duration_seconds"),
				emptyIfNull(rs.getString("ip_throttle_allowlist")),
				rs.getBoolean("hibp_enabled"),
				HibpAction.parse(rs.getString("hibp_action")),
				rs.getBoolean("hibp_protect_signup"),
				rs.getBoolean("hibp_protect_password_reset"),
				rs.getBoolean("hibp_protect_password_change"),
				HibpMode.parse(rs.getString("hibp_mode")),
				rs.getInt("hibp_timeout_ms"),
				rs.getBoolean("hibp_fail_open"),
				rs.getBoolean("turnstile_enabled"),
				BotDetectionProvider.parse(rs.getString("bot_provider")),
				rs.getString("turnstile_site_key"),
				rs.getString("turnstile_secret_key_encrypted"),
				emptyIfNull(rs.getString("turnstile_ip_allowlist")),
				TurnstilePolicy.parse(rs.getString("turnstile_login_policy")),
				TurnstilePolicy.parse(rs.getString("turnstile_signup_policy")),
				TurnstilePolicy.parse(rs.getString("turnstile_password_reset_policy")),
				TurnstileMode.parse(rs.getString("turnstile_mode")),
				rs.getInt("turnstile_failure_threshold"),
				rs.getBoolean("turnstile_protect_login"),
				rs.getBoolean("turnstile_protect_signup"),
				rs.getBoolean("turnstile_protect_password_reset"),
				rs.getBoolean("turnstile_fail_open"),
				rs.getInt("altcha_difficulty"),
				rs.getInt("altcha_challenge_ttl_seconds"),
				rs.getBoolean("block_disposable_emails"),
				rs.getBoolean("block_email_subaddresses"),
				rs.getBoolean("prevent_user_enumeration"),
				updatedAt != null ? updatedAt.toInstant() : Instant.EPOCH
		);
	}

	private static String emptyIfNull(String value) {
		return value != null ? value : "";
	}

}
