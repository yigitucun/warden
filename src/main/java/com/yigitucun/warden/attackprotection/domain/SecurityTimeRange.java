package com.yigitucun.warden.attackprotection.domain;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public enum SecurityTimeRange {
	LAST_24H("24h", 24),
	LAST_7D("7d", 28),
	LAST_30D("30d", 30),
	LAST_90D("90d", 90);

	private static final DateTimeFormatter HOUR_LABEL = DateTimeFormatter.ofPattern("HH:mm", Locale.ENGLISH)
			.withZone(ZoneOffset.UTC);
	private static final DateTimeFormatter HOUR_TOOLTIP = DateTimeFormatter.ofPattern("dd MMM HH:00 'UTC'", Locale.ENGLISH)
			.withZone(ZoneOffset.UTC);
	private static final DateTimeFormatter DAY_LABEL = DateTimeFormatter.ofPattern("dd MMM", Locale.ENGLISH)
			.withZone(ZoneOffset.UTC);
	private static final DateTimeFormatter DAY_TOOLTIP = DateTimeFormatter.ofPattern("dd MMM yyyy", Locale.ENGLISH)
			.withZone(ZoneOffset.UTC);

	private final String paramValue;
	private final int slotCount;

	SecurityTimeRange(String paramValue, int slotCount) {
		this.paramValue = paramValue;
		this.slotCount = slotCount;
	}

	public String paramValue() {
		return this.paramValue;
	}

	public int slotCount() {
		return this.slotCount;
	}

	public static SecurityTimeRange fromParam(String raw) {
		if (raw == null || raw.isBlank()) {
			return LAST_7D;
		}
		String normalized = raw.trim().toLowerCase(Locale.ROOT);
		for (SecurityTimeRange range : values()) {
			if (range.paramValue.equals(normalized)) {
				return range;
			}
		}
		return LAST_7D;
	}

	public TimeWindow resolveWindow(Instant now) {
		Instant safeNow = now != null ? now : Instant.now();
		return switch (this) {
			case LAST_24H -> {
				Instant endBucket = safeNow.truncatedTo(ChronoUnit.HOURS);
				Instant startBucket = endBucket.minus(23, ChronoUnit.HOURS);
				Instant endExclusive = endBucket.plus(1, ChronoUnit.HOURS);
				List<Instant> slots = buildSlots(startBucket, 24, 1);
				yield new TimeWindow(startBucket, endExclusive, slots);
			}
			case LAST_7D -> {
				int hourUtc = safeNow.atZone(ZoneOffset.UTC).getHour();
				int alignedHour = (hourUtc / 6) * 6;
				Instant endBucket = safeNow.atZone(ZoneOffset.UTC)
						.withHour(alignedHour)
						.withMinute(0)
						.withSecond(0)
						.withNano(0)
						.toInstant();
				Instant startBucket = endBucket.minus(27L * 6L, ChronoUnit.HOURS);
				Instant endExclusive = endBucket.plus(6, ChronoUnit.HOURS);
				List<Instant> slots = buildSlots(startBucket, 28, 6);
				yield new TimeWindow(startBucket, endExclusive, slots);
			}
			case LAST_30D -> {
				LocalDate today = LocalDate.ofInstant(safeNow, ZoneOffset.UTC);
				LocalDate startDay = today.minusDays(29);
				Instant startBucket = startDay.atStartOfDay(ZoneOffset.UTC).toInstant();
				Instant endExclusive = today.plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant();
				List<Instant> slots = buildSlots(startBucket, 30, 24);
				yield new TimeWindow(startBucket, endExclusive, slots);
			}
			case LAST_90D -> {
				LocalDate today = LocalDate.ofInstant(safeNow, ZoneOffset.UTC);
				LocalDate startDay = today.minusDays(89);
				Instant startBucket = startDay.atStartOfDay(ZoneOffset.UTC).toInstant();
				Instant endExclusive = today.plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant();
				List<Instant> slots = buildSlots(startBucket, 90, 24);
				yield new TimeWindow(startBucket, endExclusive, slots);
			}
		};
	}

	public String formatAxisLabel(Instant bucketStart, int index) {
		int last = this.slotCount - 1;
		return switch (this) {
			case LAST_24H -> (index % 4 == 0 || index == last) ? HOUR_LABEL.format(bucketStart) : "";
			case LAST_7D -> bucketStart.atZone(ZoneOffset.UTC).getHour() == 0 ? DAY_LABEL.format(bucketStart) : "";
			case LAST_30D -> (index % 5 == 0 || index == last) ? DAY_LABEL.format(bucketStart) : "";
			case LAST_90D -> (index % 15 == 0 || index == last) ? DAY_LABEL.format(bucketStart) : "";
		};
	}

	public String formatTooltipLabel(Instant bucketStart) {
		return switch (this) {
			case LAST_24H, LAST_7D -> HOUR_TOOLTIP.format(bucketStart);
			case LAST_30D, LAST_90D -> DAY_TOOLTIP.format(bucketStart);
		};
	}

	private static List<Instant> buildSlots(Instant start, int count, int stepHours) {
		List<Instant> slots = new ArrayList<>(count);
		for (int i = 0; i < count; i++) {
			slots.add(start.plus((long) i * stepHours, ChronoUnit.HOURS));
		}
		return List.copyOf(slots);
	}

	public record TimeWindow(Instant startInclusive, Instant endExclusive, List<Instant> slots) {
	}

}
