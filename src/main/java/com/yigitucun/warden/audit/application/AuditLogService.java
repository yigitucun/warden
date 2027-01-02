package com.yigitucun.warden.audit.application;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import com.yigitucun.warden.audit.domain.AuditAction;
import com.yigitucun.warden.audit.domain.AuditLog;
import com.yigitucun.warden.audit.infrastructure.AuditLogQueryRepository;
import com.yigitucun.warden.audit.infrastructure.AuditLogRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class AuditLogService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	public static final int DEFAULT_EXPORT_MAX_ROWS = 10_000;
	private static final int MAX_PAGE_SIZE = 100;

	public record AuditLogExportBatch(List<AuditLog> items, boolean truncated) {
	}
	private static final int MAX_USER_AGENT_LENGTH = 255;
	private static final int MAX_DETAILS_LENGTH = 500;

	private final AuditLogRepository auditLogRepository;
	private final AuditLogQueryRepository queryRepository;
	private final @Nullable ApplicationEventPublisher eventPublisher;
	private final @Nullable AuditActorResolver actorResolver;
	private final Clock clock;

	@Autowired
	public AuditLogService(
			AuditLogRepository auditLogRepository,
			AuditLogQueryRepository queryRepository,
			ApplicationEventPublisher eventPublisher,
			AuditActorResolver actorResolver
	) {
		this(auditLogRepository, queryRepository, eventPublisher, actorResolver, Clock.systemUTC());
	}

	AuditLogService(AuditLogRepository auditLogRepository, AuditLogQueryRepository queryRepository, Clock clock) {
		this(auditLogRepository, queryRepository, null, null, clock);
	}

	AuditLogService(
			AuditLogRepository auditLogRepository,
			AuditLogQueryRepository queryRepository,
			@Nullable ApplicationEventPublisher eventPublisher,
			@Nullable AuditActorResolver actorResolver,
			Clock clock
	) {
		this.auditLogRepository = auditLogRepository;
		this.queryRepository = queryRepository;
		this.eventPublisher = eventPublisher;
		this.actorResolver = actorResolver;
		this.clock = clock;
	}

	@Transactional
	public AuditLog record(
			UUID realmId,
			UUID actorUserId,
			String actorUsername,
			AuditAction action,
			String targetType,
			String targetId,
			String ipAddress,
			String userAgent,
			String details
	) {
		if (action == null) {
			throw new IllegalArgumentException("Audit action must not be null");
		}
		AuditLog saved = this.auditLogRepository.save(AuditLog.create(
				realmId,
				actorUserId,
				trimToNull(actorUsername, 128),
				action.name(),
				trimToNull(targetType, 64),
				trimToNull(targetId, 128),
				trimToNull(ipAddress, 64),
				trimToNull(userAgent, MAX_USER_AGENT_LENGTH),
				trimToNull(details, MAX_DETAILS_LENGTH),
				now()
		));
		if (this.eventPublisher != null) {
			this.eventPublisher.publishEvent(new AuditLogRecordedEvent(saved));
		}
		return saved;
	}

	@Transactional
	public AuditLog recordForActor(
			UUID realmId,
			Authentication authentication,
			AuditAction action,
			String targetType,
			String targetId,
			HttpServletRequest request,
			String details
	) {
		UUID actorUserId = null;
		String actorUsername = null;
		if (authentication != null) {
			actorUsername = authentication.getName();
			if (this.actorResolver != null) {
				actorUserId = this.actorResolver.resolveActorUserId(authentication);
			}
		}
		String ipAddress = request != null ? request.getRemoteAddr() : null;
		String userAgent = request != null ? request.getHeader("User-Agent") : null;
		return record(realmId, actorUserId, actorUsername, action, targetType, targetId, ipAddress, userAgent, details);
	}

	public AuditLogPage findPageByRealm(UUID realmId, String actionFilter, int page, int pageSize) {
		return findPageByRealm(realmId, actionFilter, null, null, null, page, pageSize);
	}

	public AuditLogPage findPageByRealm(
			UUID realmId,
			String actionFilter,
			String actorFilter,
			Instant from,
			Instant to,
			int page,
			int pageSize
	) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (from != null && to != null && from.isAfter(to)) {
			throw new IllegalArgumentException("'from' timestamp must not be after 'to' timestamp");
		}
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedAction = normalizeActionFilter(actionFilter);
		String normalizedActor = (actorFilter == null || actorFilter.isBlank()) ? null : actorFilter.trim();

		long totalItems = this.queryRepository.countByRealm(realmId, normalizedAction, normalizedActor, from, to);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<AuditLog> items = totalItems == 0
				? List.of()
				: this.queryRepository.findByRealm(
						realmId, normalizedAction, normalizedActor, from, to, safeSize, effectivePage * safeSize);

		return new AuditLogPage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	public AuditLogExportBatch findForExport(
			UUID realmId,
			@Nullable String actionFilter,
			@Nullable String actorFilter,
			@Nullable Instant from,
			@Nullable Instant to,
			int maxRows
	) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		if (from != null && to != null && from.isAfter(to)) {
			throw new IllegalArgumentException("'from' timestamp must not be after 'to' timestamp");
		}
		int safeMaxRows = Math.clamp(maxRows <= 0 ? DEFAULT_EXPORT_MAX_ROWS : maxRows, 1, DEFAULT_EXPORT_MAX_ROWS);
		String normalizedAction = normalizeActionFilter(actionFilter);
		String normalizedActor = (actorFilter == null || actorFilter.isBlank()) ? null : actorFilter.trim();

		List<AuditLog> rows = this.queryRepository.findByRealm(
				realmId, normalizedAction, normalizedActor, from, to, safeMaxRows + 1, 0);
		boolean truncated = rows.size() > safeMaxRows;
		List<AuditLog> items = truncated ? List.copyOf(rows.subList(0, safeMaxRows)) : rows;
		return new AuditLogExportBatch(items, truncated);
	}

	public AuditLogPage findPageByRealmAndUser(UUID realmId, UUID userId, String username, int page, int pageSize) {
		if (realmId == null || userId == null) {
			throw new IllegalArgumentException("Realm ID and user ID must not be null");
		}
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String safeUsername = username != null ? username : "";

		long totalItems = this.queryRepository.countByRealmAndUser(realmId, userId, safeUsername);
		int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
		int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
		List<AuditLog> items = totalItems == 0
				? List.of()
				: this.queryRepository.findByRealmAndUser(realmId, userId, safeUsername, safeSize, effectivePage * safeSize);

		return new AuditLogPage(items, effectivePage, safeSize, totalItems, totalPages);
	}

	public RealmActivityReport getRealmActivity(UUID realmId, ActivityRange range) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		ActivityRange effectiveRange = range != null ? range : ActivityRange.DAYS_30;
		LocalDate endDate = LocalDate.ofInstant(now(), ZoneOffset.UTC);
		LocalDate startDate = endDate.minusDays(effectiveRange.days() - 1L);
		Instant startInstant = startDate.atStartOfDay(ZoneOffset.UTC).toInstant();
		Instant endExclusiveInstant = endDate.plusDays(1L).atStartOfDay(ZoneOffset.UTC).toInstant();

		List<DailyActivityPoint> points = this.queryRepository.findDailyActivity(
				realmId,
				startDate,
				endDate,
				startInstant,
				endExclusiveInstant
		);

		long totalDau = 0;
		long totalSuccessfulLogins = 0;
		long totalSignups = 0;
		long totalFailedLogins = 0;
		for (DailyActivityPoint point : points) {
			totalDau += point.dailyActiveUsers();
			totalSuccessfulLogins += point.successfulLogins();
			totalSignups += point.signups();
			totalFailedLogins += point.failedLogins();
		}
		return new RealmActivityReport(
				effectiveRange,
				points,
				totalDau,
				totalSuccessfulLogins,
				totalSignups,
				totalFailedLogins
		);
	}

	private Instant now() {
		return Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
	}

	private static String normalizeActionFilter(String actionFilter) {
		if (actionFilter == null || actionFilter.isBlank()) {
			return null;
		}
		String trimmed = actionFilter.trim();
		for (AuditAction action : AuditAction.values()) {
			if (action.name().equals(trimmed)) {
				return action.name();
			}
		}
		return trimmed;
	}

	private static String trimToNull(String value, int maxLength) {
		if (value == null || value.isBlank()) {
			return null;
		}
		String trimmed = value.trim();
		return trimmed.length() > maxLength ? trimmed.substring(0, maxLength) : trimmed;
	}

}
