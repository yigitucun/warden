package com.yigitucun.warden.attackprotection.application;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import com.yigitucun.warden.attackprotection.domain.IpThrottleMode;
import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection;
import com.yigitucun.warden.attackprotection.domain.SecurityEventType;
import com.yigitucun.warden.attackprotection.domain.SecurityTimeRange;
import com.yigitucun.warden.attackprotection.domain.SecurityTimeRange.TimeWindow;
import com.yigitucun.warden.attackprotection.domain.TurnstileFlow;
import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityCenterQueryRepository;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityCenterQueryRepository.AggregatedBucketRow;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityCenterQueryRepository.TopIpAggregateRow;
import com.yigitucun.warden.attackprotection.infrastructure.SecurityCenterQueryRepository.TopKeyRow;
import com.yigitucun.warden.client.application.OAuth2ClientService;
import com.yigitucun.warden.client.domain.OAuth2Client;
import com.yigitucun.warden.idp.application.IdentityProviderService;
import com.yigitucun.warden.idp.domain.IdentityProvider;
import com.yigitucun.warden.retention.application.DataRetentionProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class SecurityCenterService {

	private static final int TOP_LIMIT = 5;

	private final SecurityCenterQueryRepository queryRepository;
	private final AttackProtectionSettingsService settingsService;
	private final SecurityIpBlockService ipBlockService;
	private final SecurityAlertService alertService;
	private final OAuth2ClientService clientService;
	private final IdentityProviderService identityProviderService;
	private final DataRetentionProperties retentionProperties;
	private final Clock clock;

	@Autowired
	public SecurityCenterService(
			SecurityCenterQueryRepository queryRepository,
			AttackProtectionSettingsService settingsService,
			SecurityIpBlockService ipBlockService,
			SecurityAlertService alertService,
			OAuth2ClientService clientService,
			IdentityProviderService identityProviderService,
			DataRetentionProperties retentionProperties
	) {
		this(
				queryRepository,
				settingsService,
				ipBlockService,
				alertService,
				clientService,
				identityProviderService,
				retentionProperties,
				Clock.systemUTC()
		);
	}

	SecurityCenterService(
			SecurityCenterQueryRepository queryRepository,
			AttackProtectionSettingsService settingsService,
			SecurityIpBlockService ipBlockService,
			SecurityAlertService alertService,
			OAuth2ClientService clientService,
			IdentityProviderService identityProviderService,
			DataRetentionProperties retentionProperties,
			Clock clock
	) {
		this.queryRepository = queryRepository;
		this.settingsService = settingsService;
		this.ipBlockService = ipBlockService;
		this.alertService = alertService;
		this.clientService = clientService;
		this.identityProviderService = identityProviderService;
		this.retentionProperties = retentionProperties;
		this.clock = clock;
	}

	public long getMetricRetentionDays() {
		if (this.retentionProperties == null || this.retentionProperties.getSecurityMetricBucketMaxAge() == null) {
			return 90L;
		}
		return Math.max(1L, this.retentionProperties.getSecurityMetricBucketMaxAge().toDays());
	}

	public SecurityBadgeCounts getBadgeCounts(UUID realmId) {
		return new SecurityBadgeCounts(
				this.ipBlockService.countActiveByRealm(realmId),
				this.alertService.countOpenAlerts(realmId)
		);
	}

	public SecurityFilterOptions getFilterOptions(UUID realmId) {
		Map<String, String> appMap = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
		for (OAuth2Client client : this.clientService.findAllByRealm(realmId)) {
			String label = (client.clientName() != null && !client.clientName().isBlank())
					? client.clientName().trim()
					: client.clientId();
			appMap.put(client.clientId(), label);
		}
		for (String key : this.queryRepository.findDistinctClientKeys(realmId)) {
			appMap.putIfAbsent(key, key);
		}

		Map<String, String> idpNames = new HashMap<>();
		Map<String, String> connMap = new LinkedHashMap<>();
		connMap.put("password", "Password");
		connMap.put("passkey", "Passkey");
		for (IdentityProvider idp : this.identityProviderService.findAllByRealm(realmId)) {
			String display = (idp.displayName() != null && !idp.displayName().isBlank())
					? idp.displayName().trim()
					: idp.alias();
			idpNames.put(idp.alias(), display);
			connMap.put(idp.alias(), display);
		}
		for (String key : this.queryRepository.findDistinctConnectionKeys(realmId)) {
			connMap.putIfAbsent(key, resolveConnectionLabel(key, idpNames));
		}

		List<FilterOption> apps = appMap.entrySet().stream()
				.map(e -> new FilterOption(e.getKey(), e.getValue()))
				.toList();
		List<FilterOption> connections = connMap.entrySet().stream()
				.map(e -> new FilterOption(e.getKey(), e.getValue()))
				.toList();
		return new SecurityFilterOptions(apps, connections);
	}

	public SecurityCenterOverviewReport getOverview(
			UUID realmId,
			SecurityTimeRange range,
			List<String> rawClientKeys,
			List<String> rawConnectionKeys
	) {
		Instant now = Instant.now(this.clock);
		SecurityTimeRange effectiveRange = range != null ? range : SecurityTimeRange.LAST_7D;
		List<String> clientKeys = sanitizeKeys(rawClientKeys);
		List<String> connectionKeys = sanitizeKeys(rawConnectionKeys);
		TimeWindow window = effectiveRange.resolveWindow(now);

		List<AggregatedBucketRow> rows = this.queryRepository.findAggregatedBuckets(
				realmId, effectiveRange, window.startInclusive(), window.endExclusive(), clientKeys, connectionKeys);

		SeriesMatrix matrix = buildSeriesMatrix(window.slots(), rows);
		List<String> axisLabels = buildAxisLabels(effectiveRange, window.slots());
		List<String> tooltipLabels = buildTooltipLabels(effectiveRange, window.slots());

		List<Long> ipThrottleSeries = matrix.series(SecurityEventType.IP_THROTTLE_BLOCK);
		List<Long> bruteForceSeries = matrix.series(SecurityEventType.BRUTE_FORCE_LOCKOUT);
		List<Long> botCheckSeries = matrix.series(SecurityEventType.BOT_CHECK_FAILURE);
		List<Long> mfaFailureSeries = matrix.series(SecurityEventType.MFA_FAILURE);
		List<Long> breachedSeries = sumLists(
				matrix.series(SecurityEventType.BREACHED_PASSWORD_WARN),
				matrix.series(SecurityEventType.BREACHED_PASSWORD_BLOCK)
		);

		long ipThrottleTotal = sum(ipThrottleSeries);
		long bruteForceTotal = sum(bruteForceSeries);
		long botCheckTotal = sum(botCheckSeries);
		long mfaFailureTotal = sum(mfaFailureSeries);
		long breachedTotal = sum(breachedSeries);
		long totalThreats = ipThrottleTotal + bruteForceTotal + botCheckTotal + mfaFailureTotal + breachedTotal;

		List<Long> loginSuccessSeries = matrix.series(SecurityEventType.LOGIN_SUCCESS);
		List<Long> loginFailureSeries = matrix.series(SecurityEventType.LOGIN_FAILURE);
		List<Long> signupSuccessSeries = matrix.series(SecurityEventType.SIGNUP_SUCCESS);
		List<Long> signupFailureSeries = matrix.series(SecurityEventType.SIGNUP_FAILURE);

		SecurityFilterOptions filterOptions = getFilterOptions(realmId);
		Map<String, String> appLabels = toLabelMap(filterOptions.applications());
		Map<String, String> connLabels = toLabelMap(filterOptions.connections());

		List<TopKeyRow> rawTopApps = this.queryRepository.findTopApplications(
				realmId, window.startInclusive(), window.endExclusive(), clientKeys, connectionKeys, TOP_LIMIT);
		List<TopKeyRow> rawTopConns = this.queryRepository.findTopConnections(
				realmId, window.startInclusive(), window.endExclusive(), clientKeys, connectionKeys, TOP_LIMIT);
		List<TopIpAggregateRow> rawTopIps = this.queryRepository.findTopSourceIps(
				realmId, window.startInclusive(), window.endExclusive(), clientKeys, now, TOP_LIMIT);

		List<TopEntityRow> topApps = toTopEntityRows(rawTopApps, appLabels);
		List<TopEntityRow> topConns = toTopEntityRows(rawTopConns, connLabels);
		List<TopIpRow> topIps = toTopIpRows(rawTopIps);

		return new SecurityCenterOverviewReport(
				effectiveRange,
				now,
				clientKeys,
				connectionKeys,
				filterOptions,
				axisLabels,
				tooltipLabels,
				totalThreats,
				ipThrottleTotal,
				bruteForceTotal,
				botCheckTotal,
				mfaFailureTotal,
				breachedTotal,
				ipThrottleSeries,
				bruteForceSeries,
				botCheckSeries,
				mfaFailureSeries,
				breachedSeries,
				sum(loginSuccessSeries),
				sum(loginFailureSeries),
				loginSuccessSeries,
				loginFailureSeries,
				sum(signupSuccessSeries),
				sum(signupFailureSeries),
				signupSuccessSeries,
				signupFailureSeries,
				topApps,
				topConns,
				topIps,
				getBadgeCounts(realmId)
		);
	}

	public SecurityCenterThreatMonitoringReport getThreatMonitoring(
			UUID realmId,
			SecurityTimeRange range,
			List<String> rawClientKeys,
			List<String> rawConnectionKeys
	) {
		Instant now = Instant.now(this.clock);
		SecurityTimeRange effectiveRange = range != null ? range : SecurityTimeRange.LAST_7D;
		List<String> clientKeys = sanitizeKeys(rawClientKeys);
		List<String> connectionKeys = sanitizeKeys(rawConnectionKeys);
		TimeWindow window = effectiveRange.resolveWindow(now);

		List<AggregatedBucketRow> rows = this.queryRepository.findAggregatedBuckets(
				realmId, effectiveRange, window.startInclusive(), window.endExclusive(), clientKeys, connectionKeys);
		SeriesMatrix matrix = buildSeriesMatrix(window.slots(), rows);
		List<String> axisLabels = buildAxisLabels(effectiveRange, window.slots());
		List<String> tooltipLabels = buildTooltipLabels(effectiveRange, window.slots());

		RealmAttackProtection settings = this.settingsService.getOrDefaults(realmId);
		SecurityBadgeCounts badgeCounts = getBadgeCounts(realmId);

		boolean anyTurnstileFlow = settings.turnstilePolicyFor(TurnstileFlow.LOGIN) != TurnstilePolicy.NEVER
				|| settings.turnstilePolicyFor(TurnstileFlow.SIGNUP) != TurnstilePolicy.NEVER
				|| settings.turnstilePolicyFor(TurnstileFlow.PASSWORD_RESET) != TurnstilePolicy.NEVER;
		MonitorStatus botStatus = (settings.turnstileEnabled()
				&& anyTurnstileFlow
				&& settings.turnstileSiteKey() != null
				&& !settings.turnstileSiteKey().isBlank())
				? MonitorStatus.ENABLED
				: MonitorStatus.DISABLED;

		MonitorStatus ipStatus;
		if (!settings.ipThrottleEnabled()) {
			ipStatus = MonitorStatus.DISABLED;
		}
		else if (settings.ipThrottleMode() == IpThrottleMode.MONITORING) {
			ipStatus = MonitorStatus.MONITORING;
		}
		else {
			ipStatus = MonitorStatus.ENABLED;
		}

		MonitorStatus bruteForceStatus = settings.bruteForceEnabled()
				? MonitorStatus.ENABLED
				: MonitorStatus.DISABLED;

		MonitorStatus hibpStatus = settings.hibpEnabled()
				? MonitorStatus.ENABLED
				: MonitorStatus.DISABLED;

		List<Long> botSeries = matrix.series(SecurityEventType.BOT_CHECK_FAILURE);
		List<Long> ipSeries = matrix.series(SecurityEventType.IP_THROTTLE_BLOCK);
		List<Long> bruteForceSeries = matrix.series(SecurityEventType.BRUTE_FORCE_LOCKOUT);
		List<Long> breachedWarnSeries = matrix.series(SecurityEventType.BREACHED_PASSWORD_WARN);
		List<Long> breachedBlockSeries = matrix.series(SecurityEventType.BREACHED_PASSWORD_BLOCK);

		return new SecurityCenterThreatMonitoringReport(
				effectiveRange,
				now,
				clientKeys,
				connectionKeys,
				getFilterOptions(realmId),
				axisLabels,
				tooltipLabels,
				botStatus,
				sum(botSeries),
				botSeries,
				ipStatus,
				sum(ipSeries),
				ipSeries,
				badgeCounts.activeBlockedIps(),
				bruteForceStatus,
				sum(bruteForceSeries),
				bruteForceSeries,
				hibpStatus,
				sum(breachedWarnSeries),
				sum(breachedBlockSeries),
				breachedWarnSeries,
				breachedBlockSeries,
				badgeCounts
		);
	}

	private static SeriesMatrix buildSeriesMatrix(List<Instant> slots, List<AggregatedBucketRow> rows) {
		Map<Instant, Integer> slotIndex = new HashMap<>(slots.size() * 2);
		for (int i = 0; i < slots.size(); i++) {
			slotIndex.put(slots.get(i), i);
		}
		EnumMap<SecurityEventType, long[]> data = new EnumMap<>(SecurityEventType.class);
		for (SecurityEventType type : SecurityEventType.values()) {
			data.put(type, new long[slots.size()]);
		}
		for (AggregatedBucketRow row : rows) {
			Integer idx = slotIndex.get(row.bucketStart());
			if (idx != null) {
				data.get(row.eventType())[idx] += row.totalCount();
			}
		}
		return new SeriesMatrix(data);
	}

	private static List<String> buildAxisLabels(SecurityTimeRange range, List<Instant> slots) {
		List<String> labels = new ArrayList<>(slots.size());
		for (int i = 0; i < slots.size(); i++) {
			labels.add(range.formatAxisLabel(slots.get(i), i));
		}
		return List.copyOf(labels);
	}

	private static List<String> buildTooltipLabels(SecurityTimeRange range, List<Instant> slots) {
		List<String> labels = new ArrayList<>(slots.size());
		for (Instant slot : slots) {
			labels.add(range.formatTooltipLabel(slot));
		}
		return List.copyOf(labels);
	}

	private static List<Long> sumLists(List<Long> a, List<Long> b) {
		int size = Math.min(a.size(), b.size());
		List<Long> result = new ArrayList<>(size);
		for (int i = 0; i < size; i++) {
			result.add(a.get(i) + b.get(i));
		}
		return List.copyOf(result);
	}

	private static long sum(List<Long> values) {
		long total = 0L;
		for (long v : values) {
			total += v;
		}
		return total;
	}

	private static List<TopEntityRow> toTopEntityRows(List<TopKeyRow> rows, Map<String, String> labels) {
		if (rows.isEmpty()) {
			return List.of();
		}
		long max = rows.stream().mapToLong(TopKeyRow::totalCount).max().orElse(1L);
		if (max <= 0L) {
			max = 1L;
		}
		List<TopEntityRow> result = new ArrayList<>(rows.size());
		for (TopKeyRow row : rows) {
			int percent = (int) Math.max(4, Math.min(100, Math.round((row.totalCount() * 100.0) / max)));
			result.add(new TopEntityRow(row.key(), labels.getOrDefault(row.key(), row.key()), row.totalCount(), percent));
		}
		return List.copyOf(result);
	}

	private static List<TopIpRow> toTopIpRows(List<TopIpAggregateRow> rows) {
		if (rows.isEmpty()) {
			return List.of();
		}
		long max = rows.stream().mapToLong(TopIpAggregateRow::totalCount).max().orElse(1L);
		if (max <= 0L) {
			max = 1L;
		}
		List<TopIpRow> result = new ArrayList<>(rows.size());
		for (TopIpAggregateRow row : rows) {
			int percent = (int) Math.max(4, Math.min(100, Math.round((row.totalCount() * 100.0) / max)));
			result.add(new TopIpRow(row.ipAddress(), row.totalCount(), percent, row.activelyBlocked()));
		}
		return List.copyOf(result);
	}

	private static Map<String, String> toLabelMap(List<FilterOption> options) {
		Map<String, String> map = new HashMap<>(options.size() * 2);
		for (FilterOption opt : options) {
			map.put(opt.key(), opt.label());
		}
		return map;
	}

	private static String resolveConnectionLabel(String key, Map<String, String> idpNames) {
		String idpLabel = idpNames.get(key);
		if (idpLabel != null) {
			return idpLabel;
		}
		return switch (key) {
			case "password" -> "Password";
			case "passkey" -> "Passkey";
			case "mfa" -> "MFA";
			case "signup" -> "Signup";
			case "password_reset" -> "Password Reset";
			case "password_change" -> "Password Change";
			case "login" -> "Login";
			case "monitoring" -> "Monitoring";
			case "local" -> "Local";
			default -> key;
		};
	}

	private static List<String> sanitizeKeys(List<String> raw) {
		if (raw == null || raw.isEmpty()) {
			return List.of();
		}
		return raw.stream()
				.filter(s -> s != null && !s.isBlank())
				.map(String::trim)
				.distinct()
				.toList();
	}

	private static final class SeriesMatrix {

		private final EnumMap<SecurityEventType, long[]> data;

		SeriesMatrix(EnumMap<SecurityEventType, long[]> data) {
			this.data = data;
		}

		List<Long> series(SecurityEventType type) {
			long[] arr = this.data.get(type);
			List<Long> list = new ArrayList<>(arr.length);
			for (long v : arr) {
				list.add(v);
			}
			return List.copyOf(list);
		}

	}

	public enum MonitorStatus {
		ENABLED,
		MONITORING,
		DISABLED
	}

	public record SecurityBadgeCounts(long activeBlockedIps, long openAlerts) {
	}

	public record FilterOption(String key, String label) {
	}

	public record SecurityFilterOptions(List<FilterOption> applications, List<FilterOption> connections) {
	}

	public record TopEntityRow(String key, String label, long count, int sharePercent) {
	}

	public record TopIpRow(String ipAddress, long count, int sharePercent, boolean activelyBlocked) {
	}

	public record SecurityCenterOverviewReport(
			SecurityTimeRange range,
			Instant lastUpdated,
			List<String> selectedClientKeys,
			List<String> selectedConnectionKeys,
			SecurityFilterOptions filterOptions,
			List<String> axisLabels,
			List<String> tooltipLabels,
			long totalThreats,
			long ipThrottleTotal,
			long bruteForceTotal,
			long botCheckTotal,
			long mfaFailureTotal,
			long breachedPasswordTotal,
			List<Long> ipThrottleSeries,
			List<Long> bruteForceSeries,
			List<Long> botCheckSeries,
			List<Long> mfaFailureSeries,
			List<Long> breachedPasswordSeries,
			long loginSuccessTotal,
			long loginFailureTotal,
			List<Long> loginSuccessSeries,
			List<Long> loginFailureSeries,
			long signupSuccessTotal,
			long signupFailureTotal,
			List<Long> signupSuccessSeries,
			List<Long> signupFailureSeries,
			List<TopEntityRow> topApplications,
			List<TopEntityRow> topConnections,
			List<TopIpRow> topIpAddresses,
			SecurityBadgeCounts badgeCounts
	) {

		public boolean hasActiveFilters() {
			return this.range != SecurityTimeRange.LAST_7D
					|| !this.selectedClientKeys.isEmpty()
					|| !this.selectedConnectionKeys.isEmpty();
		}

	}

	public record SecurityCenterThreatMonitoringReport(
			SecurityTimeRange range,
			Instant lastUpdated,
			List<String> selectedClientKeys,
			List<String> selectedConnectionKeys,
			SecurityFilterOptions filterOptions,
			List<String> axisLabels,
			List<String> tooltipLabels,
			MonitorStatus botDetectionStatus,
			long botCheckTotal,
			List<Long> botCheckSeries,
			MonitorStatus ipThrottleStatus,
			long ipThrottleTotal,
			List<Long> ipThrottleSeries,
			long activeBlockedIps,
			MonitorStatus bruteForceStatus,
			long bruteForceTotal,
			List<Long> bruteForceSeries,
			MonitorStatus hibpStatus,
			long breachedWarnTotal,
			long breachedBlockTotal,
			List<Long> breachedWarnSeries,
			List<Long> breachedBlockSeries,
			SecurityBadgeCounts badgeCounts
	) {

		public boolean hasActiveFilters() {
			return this.range != SecurityTimeRange.LAST_7D
					|| !this.selectedClientKeys.isEmpty()
					|| !this.selectedConnectionKeys.isEmpty();
		}

	}

}
