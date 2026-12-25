package com.yigitucun.warden.admin.web;

import java.util.List;

import com.yigitucun.warden.admin.web.SecurityChartModel.SecurityChartSeries;
import org.junit.jupiter.api.Test;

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

}
