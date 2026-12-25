package com.yigitucun.warden.admin.web;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;

public record SecurityChartModel(
		String ariaLabel,
		String srSummary,
		int width,
		int height,
		int padLeft,
		int padRight,
		int padTop,
		int padBottom,
		long yMax,
		List<String> axisLabels,
		List<String> tooltipLabels,
		List<SecurityChartSeries> series,
		boolean showLegend,
		List<HitBand> hitBands
) {

	private static final JsonMapper JSON_MAPPER = JsonMapper.builder().build();
	private static final int GRID_STEPS = 4;

	public static SecurityChartModel create(
			String ariaLabel,
			String srSummary,
			List<String> axisLabels,
			List<String> tooltipLabels,
			List<SecurityChartSeries> series,
			boolean showLegend,
			boolean compact
	) {
		int width = compact ? 640 : 720;
		int height = compact ? 185 : 220;
		int padLeft = 40;
		int padRight = 16;
		int padTop = 14;
		int padBottom = 30;

		long maxVal = 0L;
		for (SecurityChartSeries s : series) {
			for (long v : s.values()) {
				if (v > maxVal) {
					maxVal = v;
				}
			}
		}
		long yMax = computeNiceYMax(maxVal);
		List<String> immutableAxisLabels = List.copyOf(axisLabels);
		List<String> immutableTooltipLabels = List.copyOf(tooltipLabels);
		List<SecurityChartSeries> immutableSeries = List.copyOf(series);
		List<HitBand> hitBands = computeHitBands(
				padLeft,
				width - padLeft - padRight,
				padTop,
				height - padTop - padBottom,
				yMax,
				immutableAxisLabels,
				immutableTooltipLabels,
				immutableSeries
		);
		return new SecurityChartModel(
				ariaLabel,
				srSummary,
				width,
				height,
				padLeft,
				padRight,
				padTop,
				padBottom,
				yMax,
				immutableAxisLabels,
				immutableTooltipLabels,
				immutableSeries,
				showLegend,
				hitBands
		);
	}

	public static long computeNiceYMax(long rawMax) {
		if (rawMax <= 4L) {
			return 4L;
		}
		long perStep = (rawMax + GRID_STEPS - 1L) / GRID_STEPS;
		long niceStep = niceStepCeiling(perStep);
		return niceStep * GRID_STEPS;
	}

	private static long niceStepCeiling(long step) {
		if (step <= 1L) {
			return 1L;
		}
		long magnitude = 1L;
		while (magnitude * 10L <= step) {
			magnitude *= 10L;
		}
		double normalized = (double) step / magnitude;
		long multiplier;
		if (normalized <= 1.0) {
			multiplier = 1L;
		}
		else if (normalized <= 2.0) {
			multiplier = 2L;
		}
		else if (normalized <= 2.5) {
			return Math.max(1L, Math.round(2.5 * magnitude));
		}
		else if (normalized <= 5.0) {
			multiplier = 5L;
		}
		else {
			multiplier = 10L;
		}
		return multiplier * magnitude;
	}

	public int plotWidth() {
		return this.width - this.padLeft - this.padRight;
	}

	public int plotHeight() {
		return this.height - this.padTop - this.padBottom;
	}

	public int pointCount() {
		return computePointCount(this.axisLabels, this.tooltipLabels, this.series);
	}

	public double xForIndex(int index) {
		return computeXForIndex(index, pointCount(), this.padLeft, plotWidth());
	}

	public double yForValue(long value) {
		return computeYForValue(value, this.yMax, this.padTop, plotHeight());
	}

	private static int computePointCount(
			List<String> axisLabels,
			List<String> tooltipLabels,
			List<SecurityChartSeries> series
	) {
		if (!tooltipLabels.isEmpty()) {
			return tooltipLabels.size();
		}
		if (!axisLabels.isEmpty()) {
			return axisLabels.size();
		}
		return series.isEmpty() ? 0 : series.getFirst().values().size();
	}

	private static double computeXForIndex(int index, int pointCount, int padLeft, int plotWidth) {
		if (pointCount <= 1) {
			return padLeft + plotWidth / 2.0;
		}
		return padLeft + ((double) index / (pointCount - 1)) * plotWidth;
	}

	private static double computeYForValue(long value, long yMax, int padTop, int plotHeight) {
		double clamped = Math.max(0.0, Math.min(value, yMax));
		double ratio = yMax <= 0L ? 0.0 : clamped / yMax;
		return padTop + plotHeight - ratio * plotHeight;
	}

	public List<YTick> yTicks() {
		List<YTick> ticks = new ArrayList<>(GRID_STEPS + 1);
		for (int i = 0; i <= GRID_STEPS; i++) {
			long val = (this.yMax * i) / GRID_STEPS;
			ticks.add(new YTick(val, formatCoord(yForValue(val)), i == 0));
		}
		return List.copyOf(ticks);
	}

	public String polylinePoints(SecurityChartSeries s) {
		List<Long> values = s.values();
		if (values.isEmpty()) {
			return "";
		}
		StringBuilder sb = new StringBuilder(values.size() * 14);
		for (int i = 0; i < values.size(); i++) {
			if (i > 0) {
				sb.append(' ');
			}
			sb.append(formatCoord(xForIndex(i))).append(',').append(formatCoord(yForValue(values.get(i))));
		}
		return sb.toString();
	}

	private static List<HitBand> computeHitBands(
			int padLeft,
			int plotWidth,
			int padTop,
			int plotHeight,
			long yMax,
			List<String> axisLabels,
			List<String> tooltipLabels,
			List<SecurityChartSeries> series
	) {
		int n = computePointCount(axisLabels, tooltipLabels, series);
		if (n <= 0) {
			return List.of();
		}
		double step = n <= 1 ? plotWidth : (double) plotWidth / (n - 1);
		List<HitBand> bands = new ArrayList<>(n);
		for (int i = 0; i < n; i++) {
			double cx = computeXForIndex(i, n, padLeft, plotWidth);
			double xStart = i == 0 ? padLeft : cx - step / 2.0;
			double xEnd = i == n - 1 ? padLeft + plotWidth : cx + step / 2.0;
			double bandWidth = Math.max(1.0, xEnd - xStart);
			String label = i < tooltipLabels.size() ? tooltipLabels.get(i) : "";
			ArrayNode itemsNode = JSON_MAPPER.createArrayNode();
			for (SecurityChartSeries s : series) {
				long val = i < s.values().size() ? s.values().get(i) : 0L;
				itemsNode.addObject()
						.put("label", s.label())
						.put("value", val)
						.put("color", s.colorVar())
						.put("y", formatCoord(computeYForValue(val, yMax, padTop, plotHeight)));
			}
			String json = JSON_MAPPER.writeValueAsString(itemsNode);
			bands.add(new HitBand(
					i,
					formatCoord(xStart),
					formatCoord(bandWidth),
					formatCoord(cx),
					label,
					json
			));
		}
		return List.copyOf(bands);
	}

	public String formatAxisX(int index) {
		return formatCoord(xForIndex(index));
	}

	public String axisAnchor(int index) {
		int n = pointCount();
		if (n <= 1) {
			return "middle";
		}
		if (index == 0) {
			return "start";
		}
		if (index == n - 1) {
			return "end";
		}
		return "middle";
	}

	public static String formatCoord(double value) {
		return String.format(Locale.ROOT, "%.1f", value);
	}

	public record SecurityChartSeries(
			String label,
			String colorVar,
			String dotClass,
			List<Long> values
	) {

		public long total() {
			long sum = 0L;
			for (long v : this.values) {
				sum += v;
			}
			return sum;
		}

	}

	public record YTick(long value, String y, boolean baseline) {
	}

	public record HitBand(int index, String x, String width, String cx, String tooltipLabel, String tooltipJson) {
	}

}
