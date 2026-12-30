package com.yigitucun.warden.attackprotection.application;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService.CompiledAllowLists;
import com.yigitucun.warden.attackprotection.domain.IpThrottleMode;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.SecurityIpBlock;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.email.application.EmailRecipient;
import com.yigitucun.warden.email.application.EmailTemplateService;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import com.yigitucun.warden.ratelimit.application.SuspiciousIpSnapshot;
import com.yigitucun.warden.ratelimit.application.SuspiciousIpTracker;
import com.yigitucun.warden.user.application.UserService;
import com.yigitucun.warden.user.domain.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class AttackProtectionPolicyService {

	private final AttackProtectionSettingsService settingsService;
	private final SecurityIpBlockService ipBlockService;
	private final SuspiciousIpTracker suspiciousIpTracker;
	private final SecurityEventRecorder securityEventRecorder;
	private final UserService userService;
	private final AuditLogService auditLogService;
	private final EmailTemplateService emailTemplateService;
	private final Clock clock;

	@Autowired
	public AttackProtectionPolicyService(
			AttackProtectionSettingsService settingsService,
			SecurityIpBlockService ipBlockService,
			SuspiciousIpTracker suspiciousIpTracker,
			SecurityEventRecorder securityEventRecorder,
			UserService userService,
			AuditLogService auditLogService,
			EmailTemplateService emailTemplateService
	) {
		this(
				settingsService,
				ipBlockService,
				suspiciousIpTracker,
				securityEventRecorder,
				userService,
				auditLogService,
				emailTemplateService,
				Clock.systemUTC()
		);
	}

	AttackProtectionPolicyService(
			AttackProtectionSettingsService settingsService,
			SecurityIpBlockService ipBlockService,
			SuspiciousIpTracker suspiciousIpTracker,
			SecurityEventRecorder securityEventRecorder,
			UserService userService,
			AuditLogService auditLogService,
			Clock clock
	) {
		this(
				settingsService,
				ipBlockService,
				suspiciousIpTracker,
				securityEventRecorder,
				userService,
				auditLogService,
				null,
				clock
		);
	}

	AttackProtectionPolicyService(
			AttackProtectionSettingsService settingsService,
			SecurityIpBlockService ipBlockService,
			SuspiciousIpTracker suspiciousIpTracker,
			SecurityEventRecorder securityEventRecorder,
			UserService userService,
			AuditLogService auditLogService,
			EmailTemplateService emailTemplateService,
			Clock clock
	) {
		this.settingsService = settingsService;
		this.ipBlockService = ipBlockService;
		this.suspiciousIpTracker = suspiciousIpTracker;
		this.securityEventRecorder = securityEventRecorder;
		this.userService = userService;
		this.auditLogService = auditLogService;
		this.emailTemplateService = emailTemplateService;
		this.clock = clock;
	}

	public Optional<SecurityIpBlock> findActiveIpBlock(UUID realmId, String clientIp) {
		if (realmId == null) {
			return Optional.empty();
		}
		String normalizedIp = normalizeIp(clientIp);
		if (normalizedIp == null) {
			return Optional.empty();
		}
		if (this.settingsService.getAllowLists(realmId).ipThrottle().matches(normalizedIp)) {
			return Optional.empty();
		}
		return this.ipBlockService.findActiveBlock(realmId, normalizedIp);
	}

	public boolean isAccountLocked(UUID realmId, User user) {
		if (realmId == null || user == null) {
			return false;
		}
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realmId);
		return settings.bruteForceEnabled() && user.isLocked(Instant.now(this.clock));
	}

	public boolean recordLoginFailure(
			UUID realmId,
			String username,
			String clientIp,
			String userAgent,
			boolean evaluateAccountBruteForce
	) {
		return recordLoginFailure(realmId, username, clientIp, userAgent, evaluateAccountBruteForce, "");
	}

	public boolean recordLoginFailure(
			UUID realmId,
			String username,
			String clientIp,
			String userAgent,
			boolean evaluateAccountBruteForce,
			String clientKey
	) {
		if (realmId == null) {
			return false;
		}
		String safeClientKey = clientKey != null ? clientKey.trim() : "";
		String alertClientKey = safeClientKey.isEmpty() ? null : safeClientKey;
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realmId);
		CompiledAllowLists allowLists = this.settingsService.getAllowLists(realmId);
		Instant now = Instant.now(this.clock);
		String normalizedIp = normalizeIp(clientIp);
		String normalizedUsername = normalizeUsername(username);

		int ipWindowSeconds = settings.effectiveIpThrottleWindowSeconds();
		int ipDistinctThreshold = settings.effectiveIpDistinctUsernamesThreshold();
		int ipMaxFailedAttempts = settings.effectiveIpMaxFailedAttempts();
		int ipBlockDurationSeconds = settings.effectiveIpBlockDurationSeconds();

		int bfMaxAttempts = settings.effectiveMaxFailedAttempts();
		int bfWindowSeconds = settings.effectiveFailureWindowSeconds();
		int bfLockoutSeconds = settings.effectiveLockoutDurationSeconds();

		boolean ipThrottleAllowlisted = normalizedIp != null && allowLists.ipThrottle().matches(normalizedIp);
		boolean bruteForceAllowlisted = normalizedIp != null && allowLists.bruteForce().matches(normalizedIp);

		// Always record failure counts so Turnstile AFTER_FAILURES remains accurate independently.
		SuspiciousIpSnapshot snapshot = this.suspiciousIpTracker.recordFailure(
				realmId,
				normalizedIp,
				normalizedUsername,
				ipWindowSeconds
		);

		boolean accountLocked = false;
		if (evaluateAccountBruteForce && settings.bruteForceEnabled() && !bruteForceAllowlisted && normalizedUsername != null) {
			Optional<User> userOpt = this.userService.findByUsername(realmId, normalizedUsername);
			if (userOpt.isEmpty() && normalizedUsername.indexOf('@') >= 0) {
				userOpt = this.userService.findByEmail(realmId, normalizedUsername);
			}
			if (userOpt.isPresent()) {
				boolean wasAlreadyLocked = userOpt.get().isLocked(now);
				User updated = this.userService.recordFailedLogin(
						realmId,
						userOpt.get().id(),
						bfMaxAttempts,
						bfWindowSeconds,
						bfLockoutSeconds
				);
				if (updated.isLocked(now)) {
					accountLocked = true;
					this.auditLogService.record(
							realmId,
							null,
							updated.username(),
							AuditAction.LOGIN_LOCKED,
							"USER",
							updated.id().toString(),
							normalizedIp,
							userAgent,
							"Account locked after " + updated.failedLoginAttempts() + " failed login attempts"
					);
					this.securityEventRecorder.recordEvent(realmId, SecurityEventType.BRUTE_FORCE_LOCKOUT, safeClientKey, "password");
					this.securityEventRecorder.recordOrBumpAlert(
							realmId,
							SecurityEventType.BRUTE_FORCE_LOCKOUT.name(),
							SecurityAlertSeverity.HIGH,
							"Brute-force account lockout",
							"User account locked after " + updated.failedLoginAttempts() + " failed attempts",
							updated.username(),
							normalizedIp,
							alertClientKey,
							"{\"failedAttempts\":" + updated.failedLoginAttempts()
									+ ",\"lockoutDurationSeconds\":" + bfLockoutSeconds + "}"
					);
					if (!wasAlreadyLocked && this.emailTemplateService != null) {
						int lockoutMinutes = Math.max(1, Math.round(bfLockoutSeconds / 60.0f));
						this.emailTemplateService.sendSecurityNotificationAsync(
								realmId,
								EmailTemplateKey.BLOCKED_ACCOUNT,
								EmailRecipient.fromUser(updated),
								safeClientKey,
								java.util.Map.of(
										"lockout_duration_minutes", Integer.toString(lockoutMinutes),
										"source_ip", normalizedIp != null ? normalizedIp : "unknown",
										"occurred_at", EmailTemplateService.formatUtcTimestamp(now)
								)
						);
					}
				}
			}
		}

		if (settings.ipThrottleEnabled() && normalizedIp != null && !ipThrottleAllowlisted) {
			boolean distinctExceeded = snapshot.distinctUsernames() >= ipDistinctThreshold;
			boolean totalExceeded = snapshot.totalFailedAttempts() >= ipMaxFailedAttempts;
			if (distinctExceeded || totalExceeded) {
				boolean monitoring = settings.ipThrottleMode() == IpThrottleMode.MONITORING;
				String reason = distinctExceeded
						? "Credential stuffing detected (" + snapshot.distinctUsernames() + " distinct usernames)"
						: "Excessive failed login attempts from IP (" + snapshot.totalFailedAttempts() + " failures)";
				if (monitoring) {
					this.securityEventRecorder.recordEvent(realmId, SecurityEventType.IP_THROTTLE_BLOCK, safeClientKey, "monitoring");
					this.securityEventRecorder.recordOrBumpAlert(
							realmId,
							SecurityEventType.IP_THROTTLE_BLOCK.name(),
							SecurityAlertSeverity.HIGH,
							"Suspicious IP detected (Monitoring)",
							reason,
							null,
							normalizedIp,
							alertClientKey,
							"{\"enforcementMode\":\"MONITORING\""
									+ ",\"distinctUsernames\":" + snapshot.distinctUsernames()
									+ ",\"totalFailedAttempts\":" + snapshot.totalFailedAttempts()
									+ ",\"blockDurationSeconds\":" + ipBlockDurationSeconds + "}"
					);
				}
				else {
					this.ipBlockService.upsertAutoBlock(
							realmId,
							normalizedIp,
							reason,
							SecurityEventType.IP_THROTTLE_BLOCK.name(),
							ipBlockDurationSeconds
					);
					this.auditLogService.record(
							realmId,
							null,
							null,
							AuditAction.IP_THROTTLE_BLOCKED,
							"IP_BLOCK",
							normalizedIp,
							normalizedIp,
							userAgent,
							reason
					);
					this.securityEventRecorder.recordEvent(realmId, SecurityEventType.IP_THROTTLE_BLOCK, safeClientKey, "password");
					this.securityEventRecorder.recordOrBumpAlert(
							realmId,
							SecurityEventType.IP_THROTTLE_BLOCK.name(),
							SecurityAlertSeverity.HIGH,
							"Suspicious IP throttled",
							reason,
							null,
							normalizedIp,
							alertClientKey,
							"{\"enforcementMode\":\"ACTIVE\""
									+ ",\"distinctUsernames\":" + snapshot.distinctUsernames()
									+ ",\"totalFailedAttempts\":" + snapshot.totalFailedAttempts()
									+ ",\"blockDurationSeconds\":" + ipBlockDurationSeconds + "}"
					);
				}
			}
		}
		return accountLocked;
	}

	public boolean recordMfaFailure(UUID realmId, User user, String clientIp, String userAgent) {
		return recordMfaFailure(realmId, user, clientIp, userAgent, "");
	}

	public boolean recordMfaFailure(UUID realmId, User user, String clientIp, String userAgent, String clientKey) {
		if (realmId == null || user == null) {
			return false;
		}
		String safeClientKey = clientKey != null ? clientKey.trim() : "";
		this.securityEventRecorder.recordEvent(realmId, SecurityEventType.MFA_FAILURE, safeClientKey, "mfa");
		this.auditLogService.record(
				realmId,
				user.id(),
				user.username(),
				AuditAction.MFA_CHALLENGE_FAILURE,
				"USER",
				user.id().toString(),
				clientIp,
				userAgent,
				null
		);
		return recordLoginFailure(realmId, user.username(), clientIp, userAgent, true, safeClientKey);
	}

	public boolean isTurnstileRequired(UUID realmId, TurnstileFlow flow, String clientIp, String optionalUsername) {
		if (realmId == null || flow == null) {
			return false;
		}
		RealmAttackProtection settings = this.settingsService.getOrDefaults(realmId);
		if (!settings.turnstileEnabled() || !settings.isTurnstileConfigured()) {
			return false;
		}
		TurnstilePolicy policy = settings.turnstilePolicyFor(flow);
		if (policy == TurnstilePolicy.NEVER) {
			return false;
		}
		String normalizedIp = normalizeIp(clientIp);
		if (normalizedIp != null && this.settingsService.getAllowLists(realmId).turnstile().matches(normalizedIp)) {
			return false;
		}
		if (policy == TurnstilePolicy.ALWAYS) {
			return true;
		}
		int recentFailures = this.suspiciousIpTracker.countRecentFailures(
				realmId,
				normalizedIp,
				optionalUsername,
				settings.effectiveIpThrottleWindowSeconds()
		);
		return recentFailures >= settings.turnstileFailureThreshold();
	}

	private static String normalizeIp(String clientIp) {
		if (clientIp == null) {
			return null;
		}
		String trimmed = clientIp.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

	private static String normalizeUsername(String username) {
		if (username == null) {
			return null;
		}
		String trimmed = username.trim();
		return trimmed.isEmpty() ? null : trimmed;
	}

}
