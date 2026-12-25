package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.admin.web.SecurityChartModel.SecurityChartSeries;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityChartModelTest {

	@Test
	void allZeroSeriesScalesToNiceMinimumYMaxOfFour() {
		assertThat(SecurityChartModel.computeNiceYMax(0)).isEqualTo(4L);
		assertThat(SecurityChartModel.computeNiceYMax(1)).isEqualTo(4L);
		assertThat(SecurityChartModel.computeNiceYMax(4)).isEqualTo(4L);
		assertThat(SecurityChartModel.computeNiceYMax(5)).isEqualTo(8L);
		assertThat(SecurityChartModel.computeNiceYMax(17)).isEqualTo(20L);
		assertThat(SecurityChartModel.computeNiceYMax(95)).isEqualTo(100L);
		assertThat(SecurityChartModel.computeNiceYMax(100)).isEqualTo(100L);
		assertThat(SecurityChartModel.computeNiceYMax(101)).isEqualTo(200L);
	}

	@Test
	void buildsContinuousPolylineCoordinatesAndHitBands() {
		SecurityChartSeries series = new SecurityChartSeries(
				"Threats", "var(--warden-chart-1)", "warden-sc-dot-1", List.of(0L, 4L, 2L));
		SecurityChartModel chart = SecurityChartModel.create(
				"Threat trends",
				"6 total",
				List.of("01 Jan", "", "03 Jan"),
				List.of("01 Jan 2026", "02 Jan 2026", "03 Jan 2026"),
				List.of(series),
				true,
				false
		);

		assertThat(chart.yMax()).isEqualTo(4L);
		assertThat(chart.yTicks()).hasSize(5);
		assertThat(chart.yTicks().getFirst().value()).isZero();
		assertThat(chart.yTicks().getFirst().baseline()).isTrue();
		assertThat(chart.yTicks().getLast().value()).isEqualTo(4L);

		String points = chart.polylinePoints(series);
		assertThat(points.split(" ")).hasSize(3);
		assertThat(chart.hitBands()).hasSize(3);
		assertThat(chart.hitBands().get(1).tooltipLabel()).isEqualTo("02 Jan 2026");
		assertThat(chart.hitBands().get(1).tooltipJson()).contains("\"value\":4");
		assertThat(chart.axisAnchor(0)).isEqualTo("start");
		assertThat(chart.axisAnchor(1)).isEqualTo("middle");
		assertThat(chart.axisAnchor(2)).isEqualTo("end");
	}

	@Test
	void handlesEmptySeriesSafely() {
		SecurityChartSeries empty = new SecurityChartSeries("Empty", "var(--warden-chart-1)", "warden-sc-dot-1", List.of());
		SecurityChartModel chart = SecurityChartModel.create(
				"Empty chart", "0", List.of(), List.of(), List.of(empty), false, true);
		assertThat(chart.yMax()).isEqualTo(4L);
		assertThat(chart.polylinePoints(empty)).isEmpty();
		assertThat(chart.hitBands()).isEmpty();
	}

	@Test
	void serializesTooltipJsonWithoutReflectionAndPrecomputesHitBands() {
		SecurityChartSeries first = new SecurityChartSeries(
				"Alerts \"high\" <tag>", "var(--warden-chart-1)", "warden-sc-dot-1", List.of(2L, 5L));
		SecurityChartSeries second = new SecurityChartSeries(
				"Blocks", "var(--warden-chart-2)", "warden-sc-dot-2", List.of(1L, 0L));
		SecurityChartModel chart = SecurityChartModel.create(
				"Summary",
				"8 total",
				List.of("Day 1", "Day 2"),
				List.of("01 Jan 2026", "02 Jan 2026"),
				List.of(first, second),
				true,
				false
		);

		assertThat(chart.hitBands()).isSameAs(chart.hitBands());
		assertThat(chart.hitBands()).hasSize(2);

		JsonMapper mapper = JsonMapper.builder().build();
		JsonNode items = mapper.readTree(chart.hitBands().getFirst().tooltipJson());
		assertThat(items.isArray()).isTrue();
		assertThat(items).hasSize(2);

		JsonNode firstItem = items.get(0);
		assertThat(firstItem.properties().stream().map(java.util.Map.Entry::getKey).toList())
				.containsExactlyInAnyOrder("label", "value", "color", "y");
		assertThat(firstItem.get("label").asString()).isEqualTo("Alerts \"high\" <tag>");
		assertThat(firstItem.get("value").asLong()).isEqualTo(2L);
		assertThat(firstItem.get("color").asString()).isEqualTo("var(--warden-chart-1)");
		assertThat(firstItem.get("y").asString()).isEqualTo(SecurityChartModel.formatCoord(chart.yForValue(2L)));

		JsonNode secondItem = items.get(1);
		assertThat(secondItem.get("label").asString()).isEqualTo("Blocks");
		assertThat(secondItem.get("value").asLong()).isEqualTo(1L);
		assertThat(secondItem.get("color").asString()).isEqualTo("var(--warden-chart-2)");
		assertThat(secondItem.get("y").asString()).isEqualTo(SecurityChartModel.formatCoord(chart.yForValue(1L)));
	}

}
