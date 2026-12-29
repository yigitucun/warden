package com.yigitucun.warden.accesscontrol.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.accesscontrol.domain.WaitlistEntry;
import com.yigitucun.warden.accesscontrol.domain.WaitlistStatus;
import com.yigitucun.warden.accesscontrol.infrastructure.WaitlistEntryRepository;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.invitation.application.IssuedUserInvitation;
import com.yigitucun.warden.invitation.application.UserInvitationService;
import com.yigitucun.warden.realm.domain.AccessMode;
import com.yigitucun.warden.realm.domain.Realm;
import com.yigitucun.warden.user.application.UserService;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Realm-scoped waitlist submission and admin review workflows.
 *
 * <p>Approving an entry delegates directly to {@link UserInvitationService} so invitation tokens,
 * TTLs, templates, and email delivery are never duplicated.
 */
@Service
public class WaitlistService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int MAX_PAGE_SIZE = 100;

	private final WaitlistEntryRepository repository;
	private final UserService userService;
	private final UserInvitationService userInvitationService;
	private final AccessRuleService accessRuleService;
	private final AuditLogService auditLogService;
	private final Clock clock;

	@Autowired
	public WaitlistService(
			WaitlistEntryRepository repository,
			UserService userService,
			UserInvitationService userInvitationService,
			AccessRuleService accessRuleService,
			AuditLogService auditLogService
	) {
		this(repository, userService, userInvitationService, accessRuleService, auditLogService, Clock.systemUTC());
	}

	WaitlistService(
			WaitlistEntryRepository repository,
			UserService userService,
			UserInvitationService userInvitationService,
			AccessRuleService accessRuleService,
			AuditLogService auditLogService,
			Clock clock
	) {
		this.repository = repository;
		this.userService = userService;
		this.userInvitationService = userInvitationService;
		this.accessRuleService = accessRuleService;
		this.auditLogService = auditLogService;
		this.clock = clock;
	}

	public boolean isEmailDeliveryReady(UUID realmId) {
		return this.userInvitationService.isEmailDeliveryReady(realmId);
	}

	public boolean isEmailProviderEnabled(UUID realmId) {
		return this.userInvitationService.isEmailProviderEnabled(realmId);
	}

	public boolean isInvitationTemplateEnabled(UUID realmId) {
		return this.userInvitationService.isInvitationTemplateEnabled(realmId);
	}

	/**
	 * Records a public waitlist submission.
	 *
	 * <p>To prevent account and waitlist enumeration, submissions for emails that already belong to
	 * a realm user or already exist in the waitlist return silently without modifying state or
	 * revealing the existing record.
	 */
	@Transactional
	public void submit(
			Realm realm,
			String rawEmail,
			@Nullable String displayName,
			@Nullable String note,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		if (realm == null || realm.accessMode() != AccessMode.WAITLIST) {
			throw new IllegalStateException("Waitlist is not enabled for this realm");
		}
		String normalizedEmail = EmailIdentifierNormalizer.normalizeEmail(rawEmail);
		String normalizedDisplayName = trimToNull(displayName, WaitlistEntry.MAX_DISPLAY_NAME_LENGTH);
		String normalizedNote = trimToNull(note, WaitlistEntry.MAX_NOTE_LENGTH);

		if (this.accessRuleService.isBlocked(realm.id(), normalizedEmail)) {
			throw new SignupBlockedException(
					SignupAccessDecision.BLOCKED_IDENTIFIER,
					"This email address or domain is blocked in this realm"
			);
		}

		// Anti-enumeration: existing accounts and duplicate waitlist entries return the exact same neutral outcome.
		if (this.userService.findByEmail(realm.id(), normalizedEmail).isPresent()) {
			return;
		}
		Optional<WaitlistEntry> inserted = this.repository.insertIfAbsent(
				realm.id(),
				normalizedEmail,
				normalizedDisplayName,
				normalizedNote,
				now()
		);
		if (inserted.isPresent() && this.auditLogService != null) {
			WaitlistEntry entry = inserted.get();
			this.auditLogService.record(
					realm.id(),
					null,
					null,
					AuditAction.WAITLIST_JOINED,
					"WAITLIST_ENTRY",
					entry.id().toString(),
					ipAddress,
					userAgent,
					entry.email()
			);
		}
	}

	@Transactional(readOnly = true)
	public WaitlistPage findPageByRealm(
			UUID realmId,
			@Nullable WaitlistStatus statusFilter,
			@Nullable String searchQuery,
			int page,
			int pageSize
	) {
		requireRealmId(realmId);
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String trimmedSearch = (searchQuery == null || searchQuery.isBlank()) ? null : searchQuery.trim();
		long totalItems = this.repository.countByRealm(realmId, statusFilter, trimmedSearch);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		if (totalItems == 0) {
			return new WaitlistPage(List.of(), effectivePage, safeSize, 0L, 0);
		}
		List<WaitlistEntry> rows = this.repository.findPageByRealm(
				realmId,
				statusFilter,
				trimmedSearch,
				safeSize,
				effectivePage * safeSize
		);
		return new WaitlistPage(rows, effectivePage, safeSize, totalItems, totalPages);
	}

	@Transactional(readOnly = true)
	public WaitlistEntry getById(UUID realmId, UUID entryId) {
		requireRealmId(realmId);
		if (entryId == null) {
			throw new IllegalArgumentException("Waitlist entry ID must not be null");
		}
		return this.repository.findByRealmIdAndId(realmId, entryId)
				.orElseThrow(() -> new WaitlistNotFoundException("Waitlist entry not found: " + entryId));
	}

	public ApproveResult approveAndInvite(
			Realm realm,
			UUID entryId,
			Collection<UUID> roleIds,
			@Nullable String clientId,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		return approveAndInvite(realm, entryId, roleIds, clientId, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	public ApproveResult approveAndInvite(
			Realm realm,
			UUID entryId,
			Collection<UUID> roleIds,
			@Nullable String clientId,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent,
			boolean recordAudit
	) {
		if (realm == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
		WaitlistEntry entry = getById(realm.id(), entryId);
		if (!entry.status().canApprove()) {
			throw new WaitlistConflictException("Only pending or approved waitlist entries can be invited");
		}
		if (this.accessRuleService.isBlocked(realm.id(), entry.email())) {
			throw new SignupBlockedException(
					SignupAccessDecision.BLOCKED_IDENTIFIER,
					"This email address or domain is blocked in this realm"
			);
		}

		// Reuse existing invitation service (handles token generation, hashing, email delivery outside TX).
		IssuedUserInvitation issued = this.userInvitationService.createInvitation(
				realm,
				entry.email(),
				roleIds,
				clientId,
				actorUserId,
				actorUsername,
				ipAddress,
				userAgent,
				recordAudit
		);

		UUID validReviewerId = actorUserId != null
				? this.userService.findById(realm.id(), actorUserId).map(u -> u.id()).orElse(null)
				: null;
		String reviewerName = trimToNull(actorUsername, WaitlistEntry.MAX_DISPLAY_NAME_LENGTH);

		WaitlistEntry updated = this.repository.markInvited(
				realm.id(),
				entry.id(),
				issued.invitation().id(),
				validReviewerId,
				reviewerName,
				now()
		).orElseThrow(() -> new WaitlistConflictException("Waitlist entry can no longer be approved"));

		if (recordAudit && this.auditLogService != null) {
			this.auditLogService.record(
					realm.id(),
					actorUserId,
					reviewerName,
					AuditAction.WAITLIST_APPROVED,
					"WAITLIST_ENTRY",
					updated.id().toString(),
					ipAddress,
					userAgent,
					updated.email() + " invitation=" + issued.invitation().id()
			);
		}
		return new ApproveResult(updated, issued);
	}

	@Transactional
	public WaitlistEntry reject(
			Realm realm,
			UUID entryId,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		return reject(realm, entryId, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	@Transactional
	public WaitlistEntry reject(
			Realm realm,
			UUID entryId,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent,
			boolean recordAudit
	) {
		if (realm == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
		WaitlistEntry existing = getById(realm.id(), entryId);
		if (!existing.status().canReject()) {
			throw new WaitlistConflictException("Only pending or approved waitlist entries can be rejected");
		}
		UUID validReviewerId = actorUserId != null
				? this.userService.findById(realm.id(), actorUserId).map(u -> u.id()).orElse(null)
				: null;
		String reviewerName = trimToNull(actorUsername, WaitlistEntry.MAX_DISPLAY_NAME_LENGTH);

		WaitlistEntry updated = this.repository.markRejected(
				realm.id(),
				existing.id(),
				validReviewerId,
				reviewerName,
				now()
		).orElseThrow(() -> new WaitlistConflictException("Waitlist entry can no longer be rejected"));

		if (recordAudit && this.auditLogService != null) {
			this.auditLogService.record(
					realm.id(),
					actorUserId,
					reviewerName,
					AuditAction.WAITLIST_REJECTED,
					"WAITLIST_ENTRY",
					updated.id().toString(),
					ipAddress,
					userAgent,
					updated.email()
			);
		}
		return updated;
	}

	@Transactional
	public void delete(
			Realm realm,
			UUID entryId,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent
	) {
		delete(realm, entryId, actorUserId, actorUsername, ipAddress, userAgent, true);
	}

	@Transactional
	public void delete(
			Realm realm,
			UUID entryId,
			@Nullable UUID actorUserId,
			@Nullable String actorUsername,
			@Nullable String ipAddress,
			@Nullable String userAgent,
			boolean recordAudit
	) {
		if (realm == null) {
			throw new IllegalArgumentException("Realm must not be null");
		}
		WaitlistEntry existing = getById(realm.id(), entryId);
		this.repository.deleteByRealmIdAndId(realm.id(), entryId);

		if (recordAudit && this.auditLogService != null) {
			this.auditLogService.record(
					realm.id(),
					actorUserId,
					trimToNull(actorUsername, WaitlistEntry.MAX_DISPLAY_NAME_LENGTH),
					AuditAction.WAITLIST_DELETED,
					"WAITLIST_ENTRY",
					existing.id().toString(),
					ipAddress,
					userAgent,
					existing.email()
			);
		}
	}

	private static @Nullable String trimToNull(@Nullable String value, int maxLength) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		if (trimmed.isEmpty()) {
			return null;
		}
		return trimmed.length() > maxLength ? trimmed.substring(0, maxLength) : trimmed;
	}

	private static void requireRealmId(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	public record ApproveResult(WaitlistEntry entry, IssuedUserInvitation invitation) {
	}

}
