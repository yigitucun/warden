@import com.yigitucun.warden.admin.web.SecurityChartModel
@import com.yigitucun.warden.admin.web.SecurityChartModel.HitBand
@import com.yigitucun.warden.admin.web.SecurityChartModel.SecurityChartSeries
@import com.yigitucun.warden.admin.web.SecurityChartModel.YTick

@param SecurityChartModel chart

<div class="warden-chart-root" data-warden-chart="true">
    <p class="sr-only">${chart.srSummary()}</p>
    <svg xmlns="http://www.w3.org/2000/svg"
         viewBox="0 0 ${chart.width()} ${chart.height()}"
         class="warden-chart-svg"
         role="img"
         aria-label="${chart.ariaLabel()}">
        @for(YTick tick : chart.yTicks())
            <line x1="${chart.padLeft()}"
                  y1="${tick.y()}"
                  x2="${chart.width() - chart.padRight()}"
                  y2="${tick.y()}"
                  class="${tick.baseline() ? "warden-chart-baseline" : "warden-chart-gridline"}" />
            <text x="${chart.padLeft() - 8}"
                  y="${tick.y()}"
                  text-anchor="end"
                  dominant-baseline="middle"
                  class="warden-chart-axis-text">${tick.value()}</text>
        @endfor

        @for(int i = 0; i < chart.axisLabels().size(); i++)
            !{String xLabel = chart.axisLabels().get(i);}
            @if(xLabel != null && !xLabel.isEmpty())
                <text x="${chart.formatAxisX(i)}"
                      y="${chart.height() - 8}"
                      text-anchor="${chart.axisAnchor(i)}"
                      class="warden-chart-axis-text">${xLabel}</text>
            @endif
        @endfor

        <line data-chart-crosshair="true"
              x1="0"
              y1="${chart.padTop()}"
              x2="0"
              y2="${chart.height() - chart.padBottom()}"
              class="warden-chart-crosshair"
              visibility="hidden" />

        @for(SecurityChartSeries s : chart.series())
            <polyline points="${chart.polylinePoints(s)}"
                      stroke="${s.colorVar()}"
                      class="warden-chart-line" />
        @endfor

        <g data-chart-dots="true" pointer-events="none"></g>

        @for(HitBand band : chart.hitBands())
            <rect x="${band.x()}"
                  y="${chart.padTop()}"
                  width="${band.width()}"
                  height="${chart.plotHeight()}"
                  class="warden-chart-hit"
                  tabindex="-1"
                  data-chart-index="${band.index()}"
                  data-chart-cx="${band.cx()}"
                  data-tooltip-label="${band.tooltipLabel()}"
                  data-tooltip-items="${band.tooltipJson()}" />
        @endfor
    </svg>

    <div class="warden-chart-tooltip" data-chart-tooltip="true" hidden></div>

    @if(chart.showLegend() && !chart.series().isEmpty())
        <ul class="mt-3 flex flex-wrap items-center justify-center gap-x-5 gap-y-1.5 text-xs text-muted-foreground">
            @for(SecurityChartSeries s : chart.series())
                <li class="inline-flex items-center gap-1.5">
                    <span class="warden-sc-dot ${s.dotClass()}" aria-hidden="true"></span>
                    <span>${s.label()}</span>
                </li>
            @endfor
        </ul>
    @endif
</div>
