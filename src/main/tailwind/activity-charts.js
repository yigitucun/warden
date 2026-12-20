(function () {
    "use strict";

    function initActivityCharts() {
        var dataEl = document.getElementById("activity-chart-data");
        if (!dataEl || !window.basecoat || typeof window.basecoat.chart !== "function") {
            return;
        }

        var payload;
        try {
            payload = JSON.parse(dataEl.textContent || "{}");
        } catch (err) {
            return;
        }

        var seriesMap = payload && payload.series ? payload.series : {};
        var canvases = document.querySelectorAll("canvas[data-activity-chart]");
        canvases.forEach(function (canvas) {
            var key = canvas.getAttribute("data-activity-chart");
            var series = key ? seriesMap[key] : null;
            if (!series || !Array.isArray(series.points)) {
                return;
            }

            if (typeof canvas._destroy === "function") {
                canvas._destroy();
            }

            var colorToken = canvas.getAttribute("data-chart-color") || "var(--chart-1)";

            window.basecoat.chart(canvas, {
                type: "line",
                data: series.points,
                labelKey: "label",
                legend: false,
                tooltip: true,
                series: {
                    value: {
                        label: series.label || key,
                        color: colorToken,
                        surface: "gradient",
                        dataset: {
                            tension: 0.3,
                            borderWidth: 2,
                            pointRadius: 0,
                            pointHoverRadius: 4
                        }
                    }
                },
                options: {
                    scales: {
                        x: {
                            ticks: {
                                maxRotation: 0,
                                autoSkip: true,
                                maxTicksLimit: 7
                            }
                        },
                        y: {
                            beginAtZero: true,
                            ticks: {
                                display: true,
                                precision: 0,
                                maxTicksLimit: 5
                            }
                        }
                    }
                }
            });
        });
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initActivityCharts);
    } else {
        initActivityCharts();
    }

    document.addEventListener("htmx:afterSwap", initActivityCharts);
})();
