package com.yigitucun.warden.attackprotection.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.SecurityAlert;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity;
import com.yigitucun.warden.attackprotection.domain.SecurityAlertStatus;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityAlertRepository;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityMetricBucketRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class SecurityEventRecorder {

	public static final Duration ALERT_DEDUPLICATION_WINDOW = Duration.ofHours(24);
	private static final Logger log = LoggerFactory.getLogger(SecurityEventRecorder.class);
	private static final int MAX_CLIENT_KEY_LENGTH = 128;
	private static final int MAX_CONNECTION_KEY_LENGTH = 64;
	private static final int MAX_ALERT_TYPE_LENGTH = 48;
	private static final int MAX_TITLE_LENGTH = 255;
	private static final int MAX_USERNAME_LENGTH = 255;
	private static final int MAX_IP_LENGTH = 64;

	private final SecurityMetricBucketRepository metricBucketRepository;
	private final SecurityAlertRepository alertRepository;
	private final Clock clock;

	@Autowired
	public SecurityEventRecorder(
			SecurityMetricBucketRepository metricBucketRepository,
			SecurityAlertRepository alertRepository
	) {
		this(metricBucketRepository, alertRepository, Clock.systemUTC());
	}

	SecurityEventRecorder(
			SecurityMetricBucketRepository metricBucketRepository,
			SecurityAlertRepository alertRepository,
			Clock clock
	) {
		this.metricBucketRepository = metricBucketRepository;
		this.alertRepository = alertRepository;
		this.clock = clock;
	}

	public void recordEvent(UUID realmId, SecurityEventType eventType, String clientKey, String connectionKey) {
		if (realmId == null || eventType == null) {
			return;
		}
		try {
			Instant now = Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
			this.metricBucketRepository.incrementBucket(
					realmId,
					now,
					eventType,
					normalizeKey(clientKey, MAX_CLIENT_KEY_LENGTH),
					normalizeKey(connectionKey, MAX_CONNECTION_KEY_LENGTH)
			);
		}
		catch (RuntimeException ex) {
			log.warn("Failed to record security metric event {} for realm {}: {}",
					eventType, realmId, ex.getMessage());
		}
	}

	public void recordOrBumpAlert(
			UUID realmId,
			String alertType,
			SecurityAlertSeverity severity,
			String title,
			String summary,
			String subjectUsername,
			String sourceIp,
			String clientKey,
			String metadataJson
	) {
		if (realmId == null || alertType == null || alertType.isBlank() || severity == null) {
			return;
		}
		try {
			Instant now = Instant.now(this.clock).truncatedTo(ChronoUnit.MICROS);
			Instant windowStart = now.minus(ALERT_DEDUPLICATION_WINDOW);
			String safeAlertType = truncate(alertType.trim(), MAX_ALERT_TYPE_LENGTH);
			String safeTitle = truncate(title != null && !title.isBlank() ? title.trim() : safeAlertType, MAX_TITLE_LENGTH);
			String safeUsername = trimAndTruncate(subjectUsername, MAX_USERNAME_LENGTH);
			String safeIp = trimAndTruncate(sourceIp, MAX_IP_LENGTH);
			String safeClientKey = trimAndTruncate(clientKey, MAX_CLIENT_KEY_LENGTH);

			Optional<UUID> existing = this.alertRepository.findOpenForDeduplication(
					realmId,
					safeAlertType,
					safeIp,
					safeUsername,
					windowStart
			);
			if (existing.isPresent()) {
				this.alertRepository.bumpOccurrence(realmId, existing.get(), now, safeTitle, summary, metadataJson);
				return;
			}

			SecurityAlert alert = new SecurityAlert(
					null,
					realmId,
					safeAlertType,
					severity,
					SecurityAlertStatus.OPEN,
					safeTitle,
					summary,
					safeUsername,
					safeIp,
					safeClientKey,
					metadataJson,
					1L,
					now,
					now,
					null,
					null,
					null,
					null
			);
			this.alertRepository.insert(alert);
		}
		catch (RuntimeException ex) {
			log.warn("Failed to record security alert {} for realm {}: {}",
					alertType, realmId, ex.getMessage());
		}
	}

	private static String normalizeKey(String value, int maxLength) {
		if (value == null) {
			return "";
		}
		String trimmed = value.trim();
		if (trimmed.isEmpty()) {
			return "";
		}
		return truncate(trimmed, maxLength);
	}

	private static String trimAndTruncate(String value, int maxLength) {
		if (value == null) {
			return null;
		}
		String trimmed = value.trim();
		if (trimmed.isEmpty()) {
			return null;
		}
		return truncate(trimmed, maxLength);
	}

	private static String truncate(String value, int maxLength) {
		return value.length() <= maxLength ? value : value.substring(0, maxLength);
	}

}
