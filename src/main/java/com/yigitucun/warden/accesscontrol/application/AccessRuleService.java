package com.yigitucun.warden.accesscontrol.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.domain.AccessRuleMatchType;
import com.yigitucun.warden.accesscontrol.domain.AccessRuleType;
import com.yigitucun.warden.accesscontrol.domain.RealmAccessRule;
import com.yigitucun.warden.accesscontrol.infrastructure.RealmAccessRuleRepository;
import com.yigitucun.warden.attackprotection.application.AttackProtectionSettingsService;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.Realm;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Realm-scoped allowlist/blocklist management and deterministic signup access evaluation.
 *
 * <p>Precedence order:
 * <ol>
 *   <li><strong>Blocklist always wins</strong> over Allowlist, OPEN mode, and valid invitations.</li>
 *   <li>Valid invitation bypasses {@code accessMode}, {@code allowlistEnabled}, disposable, and subaddress checks.</li>
 *   <li>{@code accessMode != OPEN} blocks direct self-signup.</li>
 *   <li>{@code blockDisposableEmails} blocks known disposable domains and subdomains.</li>
 *   <li>{@code blockEmailSubaddresses} blocks local-parts containing {@code +}.</li>
 *   <li>{@code OPEN + allowlistEnabled=true} requires matching an ALLOW rule (exact email or domain/subdomain).</li>
 * </ol>
 */
@Service
public class AccessRuleService {

	private final RealmAccessRuleRepository repository;
	private final DisposableEmailChecker disposableEmailChecker;
	private final AttackProtectionSettingsService attackProtectionSettingsService;
	private final AuditLogService auditLogService;
	private final Clock clock;

	@Autowired
	public AccessRuleService(
			RealmAccessRuleRepository repository,
			DisposableEmailChecker disposableEmailChecker,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AuditLogService auditLogService
	) {
		this(repository, disposableEmailChecker, attackProtectionSettingsService, auditLogService, Clock.systemUTC());
	}

	AccessRuleService(
			RealmAccessRuleRepository repository,
			DisposableEmailChecker disposableEmailChecker,
			AttackProtectionSettingsService attackProtectionSettingsService,
			AuditLogService auditLogService,
			Clock clock
	) {
		this.repository = repository;
		this.disposableEmailChecker = disposableEmailChecker;
		this.attackProtectionSettingsService = attackProtectionSettingsService;
		this.auditLogService = auditLogService;
		this.clock = clock;
	}

	@Transactional(readOnly = true)
	public List<RealmAccessRule> listByRealm(
			UUID realmId,
			@Nullable AccessRuleType ruleType,
			@Nullable AccessRuleMatchType matchType
	) {
		requireRealmId(realmId);
		return this.repository.findByRealm(realmId, ruleType, matchType);
	}

	@Transactional(readOnly = true)
	public RealmAccessRule getById(UUID realmId, UUID ruleId) {
		requireRealmId(realmId);
		if (ruleId == null) {
			throw new IllegalArgumentException("Rule ID must not be null");
		}
		return this.repository.findByRealmIdAndId(realmId, ruleId)
				.orElseThrow(() -> new AccessRuleNotFoundException("Access rule not found: " + ruleId));
	}

	@Transactional
	public RealmAccessRule create(
			UUID realmId,
			AccessRuleType ruleType,
			AccessRuleMatchType matchType,
			String rawValue,
			@Nullable String reason,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		return create(realmId, ruleType, matchType, rawValue, reason, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	@Transactional
	public RealmAccessRule create(
			UUID realmId,
			AccessRuleType ruleType,
			AccessRuleMatchType matchType,
			String rawValue,
			@Nullable String reason,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent,
			boolean recordAudit
	) {
		requireRealmId(realmId);
		if (ruleType == null) {
			throw new IllegalArgumentException("Rule type must not be null");
		}
		if (matchType == null) {
			throw new IllegalArgumentException("Match type must not be null");
		}
		String normalizedValue = switch (matchType) {
			case EMAIL -> EmailIdentifierNormalizer.normalizeEmail(rawValue);
			case DOMAIN -> EmailIdentifierNormalizer.normalizeDomain(rawValue);
		};
		String normalizedReason = normalizeReason(reason);

		if (this.repository.existsExact(realmId, ruleType, matchType, normalizedValue)) {
			throw new AccessRuleConflictException("An identical access rule already exists");
		}

		RealmAccessRule saved;
		try {
			saved = this.repository.insert(realmId, ruleType, matchType, normalizedValue, normalizedReason, now());
		}
		catch (DuplicateKeyException ex) {
			throw new AccessRuleConflictException("An identical access rule already exists");
		}

		if (recordAudit && this.auditLogService != null) {
			this.auditLogService.record(
					realmId,
					actorUserId,
					actorUsername,
					AuditAction.ACCESS_RULE_CREATED,
					"ACCESS_RULE",
					saved.id().toString(),
					ipAddress,
					userAgent,
					ruleType.name() + ":" + matchType.name() + "=" + normalizedValue
			);
		}
		return saved;
	}

	@Transactional
	public RealmAccessRule updateReason(UUID realmId, UUID ruleId, @Nullable String reason) {
		requireRealmId(realmId);
		if (ruleId == null) {
			throw new IllegalArgumentException("Rule ID must not be null");
		}
		String normalizedReason = normalizeReason(reason);
		return this.repository.updateReason(realmId, ruleId, normalizedReason)
				.orElseThrow(() -> new AccessRuleNotFoundException("Access rule not found: " + ruleId));
	}

	@Transactional
	public void delete(
			UUID realmId,
			UUID ruleId,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		delete(realmId, ruleId, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	@Transactional
	public void delete(
			UUID realmId,
			UUID ruleId,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent,
			boolean recordAudit
	) {
		requireRealmId(realmId);
		if (ruleId == null) {
			throw new IllegalArgumentException("Rule ID must not be null");
		}
		RealmAccessRule existing = this.repository.findByRealmIdAndId(realmId, ruleId)
				.orElseThrow(() -> new AccessRuleNotFoundException("Access rule not found: " + ruleId));
		this.repository.deleteByRealmIdAndId(realmId, ruleId);

		if (recordAudit && this.auditLogService != null) {
			this.auditLogService.record(
					realmId,
					actorUserId,
					actorUsername,
					AuditAction.ACCESS_RULE_DELETED,
					"ACCESS_RULE",
					existing.id().toString(),
					ipAddress,
					userAgent,
					existing.ruleType().name() + ":" + existing.matchType().name() + "=" + existing.value()
			);
		}
	}

	public boolean isBlocked(UUID realmId, String email) {
		requireRealmId(realmId);
		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmailLenient(email);
		if (normalizedEmail == null) {
			return false;
		}
		List<RealmAccessRule> blockRules = this.repository.findByRealm(realmId, AccessRuleType.BLOCK, null);
		return matchesAny(blockRules, normalizedEmail);
	}

	public boolean isAllowlisted(UUID realmId, String email) {
		requireRealmId(realmId);
		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmailLenient(email);
		if (normalizedEmail == null) {
			return false;
		}
		List<RealmAccessRule> allowRules = this.repository.findByRealm(realmId, AccessRuleType.ALLOW, null);
		return matchesAny(allowRules, normalizedEmail);
	}

	public SignupAccessDecision evaluateSignup(Realm realm, String email, boolean hasValidInvitation) {
		if (realm == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmail(email);

		// 1. Blocklist always wins over Allowlist, OPEN mode, and valid invitations.
		if (isBlocked(realm.id(), normalizedEmail)) {
			return SignupAccessDecision.BLOCKED_IDENTIFIER;
		}

		// 2. Valid invitation works under INVITE_ONLY and WAITLIST (and bypasses allowlist/disposable/subaddress).
		if (hasValidInvitation) {
			return SignupAccessDecision.ALLOWED;
		}

		// 3. Direct self-signup requires OPEN access mode.
		if (realm.accessMode() != AccessMode.OPEN) {
			return SignupAccessDecision.BLOCKED_ACCESS_MODE;
		}

		// 4. Signup abuse protections from Attack Protection settings.
		RealmAttackProtection protection = this.attackProtectionSettingsService != null
				? this.attackProtectionSettingsService.getOrDefaults(realm.id())
				: null;
		if (protection != null && protection.blockDisposableEmails()
				&& this.disposableEmailChecker.isDisposable(normalizedEmail)) {
			return SignupAccessDecision.BLOCKED_DISPOSABLE;
		}
		if (protection != null && protection.blockEmailSubaddresses()
				&& EmailIdentifierNormalizer.hasSubaddress(normalizedEmail)) {
			return SignupAccessDecision.BLOCKED_SUBADDRESS;
		}

		// 5. OPEN + allowlist_enabled=true requires matching an ALLOW rule.
		if (realm.allowlistEnabled() && !isAllowlisted(realm.id(), normalizedEmail)) {
			return SignupAccessDecision.BLOCKED_NOT_ALLOWLISTED;
		}

		return SignupAccessDecision.ALLOWED;
	}

	public boolean isDisposableEmail(String email) {
		return this.disposableEmailChecker.isDisposable(email);
	}

	public int disposableDomainCount() {
		return this.disposableEmailChecker.domainCount();
	}

	private static boolean matchesAny(List<RealmAccessRule> rules, String normalizedEmail) {
		if (rules == null || rules.isEmpty()) {
			return false;
		}
		String candidateDomain = EmailIdentifierNormalizer.extractDomain(normalizedEmail);
		for (RealmAccessRule rule : rules) {
			if (rule.matchType() == AccessRuleMatchType.EMAIL) {
				if (normalizedEmail.equals(rule.value())) {
					return true;
				}
			}
			else if (rule.matchType() == AccessRuleMatchType.DOMAIN) {
				if (EmailIdentifierNormalizer.domainMatches(candidateDomain, rule.value())) {
					return true;
				}
			}
		}
		return false;
	}

	private static @Nullable String normalizeReason(@Nullable String reason) {
		if (reason == null) {
			return null;
		}
		String trimmed = reason.trim();
		if (trimmed.isEmpty()) {
			return null;
		}
		if (trimmed.length() > RealmAccessRule.MAX_REASON_LENGTH) {
			throw new IllegalArgumentException(
					"Reason must not exceed " + RealmAccessRule.MAX_REASON_LENGTH + " characters");
		}
		return trimmed;
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

}
