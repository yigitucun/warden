package com.yigitucun.warden.attackprotection.application;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.SecurityAlert;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertStatus;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityAlertRepository;
import com.yigitucun.warden.audit.application.AuditLogService;
import com.yigitucun.warden.audit.domain.AuditAction;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Service
public class SecurityAlertService {

	public static final int DEFAULT_PAGE_SIZE = 25;
	private static final int MAX_PAGE_SIZE = 100;
	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();

	private final SecurityAlertRepository alertRepository;
	private final AuditLogService auditLogService;
	private final Clock clock;
	private final TransactionOperations readTx;
	private final TransactionOperations writeTx;

	@Autowired
	public SecurityAlertService(
			SecurityAlertRepository alertRepository,
			AuditLogService auditLogService,
			PlatformTransactionManager transactionManager
	) {
		this(alertRepository, auditLogService, Clock.systemUTC(), transactionManager);
	}

	SecurityAlertService(
			SecurityAlertRepository alertRepository,
			AuditLogService auditLogService,
			Clock clock,
			PlatformTransactionManager transactionManager
	) {
		this.alertRepository = alertRepository;
		this.auditLogService = auditLogService;
		this.clock = clock;
		this.readTx = createReadTx(transactionManager);
		this.writeTx = createWriteTx(transactionManager);
	}

	public SecurityAlertPage findPageByRealm(
			UUID realmId,
			SecurityAlertStatus status,
			SecurityAlertSeverity severity,
			String alertType,
			String searchQuery,
			int page,
			int pageSize
	) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		int safePage = Math.max(page, 0);
		int safeSize = Math.clamp(pageSize <= 0 ? DEFAULT_PAGE_SIZE : pageSize, 1, MAX_PAGE_SIZE);
		String normalizedType = alertType != null && !alertType.isBlank() ? alertType.trim() : null;
		String normalizedQuery = searchQuery != null && !searchQuery.isBlank() ? searchQuery.trim() : null;

		return this.readTx.execute(tx -> {
			long totalItems = this.alertRepository.countByRealm(realmId, status, severity, normalizedType, normalizedQuery);
			int totalPages = totalItems == 0 ? 0 : (int) Math.ceil((double) totalItems / safeSize);
			int effectivePage = totalPages == 0 ? 0 : Math.min(safePage, totalPages - 1);
			List<SecurityAlert> items = totalItems == 0
					? List.of()
					: this.alertRepository.findPageByRealm(
							realmId, status, severity, normalizedType, normalizedQuery, safeSize, effectivePage * safeSize);
			return new SecurityAlertPage(items, effectivePage, safeSize, totalItems, totalPages);
		});
	}

	public long countOpenAlerts(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		return this.readTx.execute(tx -> this.alertRepository.countOpenByRealm(realmId));
	}

	public List<String> findDistinctAlertTypes(UUID realmId) {
		if (realmId == null) {
			throw new IllegalArgumentException("Realm ID must not be null");
		}
		return this.readTx.execute(tx -> this.alertRepository.findDistinctAlertTypes(realmId));
	}

	public Optional<SecurityAlert> acknowledgeAlert(UUID realmId, UUID alertId, String actorUsername) {
		return acknowledgeAlert(realmId, alertId, SecurityActor.ofUsername(actorUsername));
	}

	public Optional<SecurityAlert> acknowledgeAlert(UUID realmId, UUID alertId, SecurityActor actor) {
		if (realmId == null || alertId == null) {
			return Optional.empty();
		}
		SecurityActor effectiveActor = actor != null ? actor : SecurityActor.ofUsername("system");
		Instant now = Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
		return this.writeTx.execute(tx -> {
			Optional<SecurityAlert> existingOpt = this.alertRepository.findByRealmIdAndId(realmId, alertId);
			if (existingOpt.isEmpty()) {
				return Optional.empty();
			}
			SecurityAlert existing = existingOpt.get();
			if (existing.status() != SecurityAlertStatus.OPEN) {
				return Optional.of(existing);
			}
			Optional<SecurityAlert> updated = this.alertRepository.acknowledge(
					realmId, alertId, effectiveActor.displayName(), now);
			if (updated.isPresent() && this.auditLogService != null) {
				SecurityAlert alert = updated.get();
				this.auditLogService.record(
						realmId,
						effectiveActor.userId(),
						effectiveActor.username(),
						AuditAction.SECURITY_ALERT_ACKNOWLEDGED,
						"SECURITY_ALERT",
						alert.id().toString(),
						effectiveActor.ipAddress(),
						effectiveActor.userAgent(),
						"type=" + alert.alertType() + ", severity=" + alert.severity().name()
								+ (alert.sourceIp() != null ? ", sourceIp=" + alert.sourceIp() : "")
				);
			}
			return updated.or(() -> Optional.of(existing));
		});
	}

	public Optional<SecurityAlert> resolveAlert(UUID realmId, UUID alertId, String actorUsername) {
		return resolveAlert(realmId, alertId, SecurityActor.ofUsername(actorUsername));
	}

	public Optional<SecurityAlert> resolveAlert(UUID realmId, UUID alertId, SecurityActor actor) {
		if (realmId == null || alertId == null) {
			return Optional.empty();
		}
		SecurityActor effectiveActor = actor != null ? actor : SecurityActor.ofUsername("system");
		Instant now = Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
		return this.writeTx.execute(tx -> {
			Optional<SecurityAlert> existingOpt = this.alertRepository.findByRealmIdAndId(realmId, alertId);
			if (existingOpt.isEmpty()) {
				return Optional.empty();
			}
			SecurityAlert existing = existingOpt.get();
			if (existing.status() == SecurityAlertStatus.RESOLVED) {
				return Optional.of(existing);
			}
			Optional<SecurityAlert> updated = this.alertRepository.resolve(
					realmId, alertId, effectiveActor.displayName(), now);
			if (updated.isPresent() && this.auditLogService != null) {
				SecurityAlert alert = updated.get();
				this.auditLogService.record(
						realmId,
						effectiveActor.userId(),
						effectiveActor.username(),
						AuditAction.SECURITY_ALERT_RESOLVED,
						"SECURITY_ALERT",
						alert.id().toString(),
						effectiveActor.ipAddress(),
						effectiveActor.userAgent(),
						"type=" + alert.alertType() + ", severity=" + alert.severity().name()
								+ (alert.sourceIp() != null ? ", sourceIp=" + alert.sourceIp() : "")
				);
			}
			return updated.or(() -> Optional.of(existing));
		});
	}

	public static String prettyFormatMetadata(String rawJson) {
		if (rawJson == null || rawJson.isBlank()) {
			return "";
		}
		try {
			JsonNode node = JSON_MAPPER.readTree(rawJson);
			return JSON_MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(node);
		}
		catch (RuntimeException ex) {
			return rawJson;
		}
	}

	private static TransactionOperations createReadTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		TransactionTemplate template = new TransactionTemplate(transactionManager);
		template.setReadOnly(true);
		return template;
	}

	private static TransactionOperations createWriteTx(PlatformTransactionManager transactionManager) {
		if (transactionManager == null) {
			return TransactionOperations.withoutTransaction();
		}
		return new TransactionTemplate(transactionManager);
	}

}
