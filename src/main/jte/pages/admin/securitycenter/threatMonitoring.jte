@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.admin.web.SecurityChartModel
@import com.yigitucun.warden.attackprotection.application.SecurityCenterService.MonitorStatus
@import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityCenterThreatMonitoringReport
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param SecurityCenterThreatMonitoringReport report
@param long retentionDays
@param String refreshHref
@param SecurityChartModel botChart
@param SecurityChartModel ipThrottleChart
@param SecurityChartModel bruteForceChart
@param SecurityChartModel breachedChart

!{String baseUrl = "/admin/realms/" + realm.name() + "/security-center";}
!{String apBase = "/admin/realms/" + realm.name() + "/attack-protection";}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.securityCenter.tab.threatMonitoring"),
    wideContent = true,
    content = @`
        <div class="space-y-6">
            @template.pages.admin.securitycenter.header(
                localizer = localizer,
                realm = realm,
                activeTab = "threat-monitoring",
                lastUpdated = report.lastUpdated(),
                retentionDays = retentionDays,
                refreshHref = refreshHref,
                badgeCounts = report.badgeCounts()
            )

            @template.pages.admin.securitycenter.filterBar(
                localizer = localizer,
                actionUrl = baseUrl + "/threat-monitoring",
                selectedRange = report.range(),
                selectedClientKeys = report.selectedClientKeys(),
                selectedConnectionKeys = report.selectedConnectionKeys(),
                filterOptions = report.filterOptions(),
                hasActiveFilters = report.hasActiveFilters()
            )

            <div class="space-y-5">
                <%-- 1. Bots detected --%>
                <section class="rounded-xl border border-border bg-card p-5 space-y-4">
                    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <div class="flex items-center gap-2.5 flex-wrap">
                            <h2 class="text-base font-semibold text-foreground">${localizer.localize("admin.securityCenter.monitor.bots.title")}</h2>
                            <span class="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted/40 px-2.5 py-0.5 text-xs font-medium text-foreground">
                                <span class="size-2 rounded-full ${report.botDetectionStatus() == MonitorStatus.ENABLED ? "bg-emerald-500" : "bg-muted-foreground/40"}" aria-hidden="true"></span>
                                <span>${report.botDetectionStatus() == MonitorStatus.ENABLED ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}</span>
                            </span>
                        </div>
                        <a href="${apBase}/bot-detection" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                            ${localizer.localize("admin.securityCenter.action.configure")}
                        </a>
                    </div>
                    <div class="grid grid-cols-1 gap-6 lg:grid-cols-4 items-center">
                        <div class="lg:col-span-3 min-w-0">
                            @template.tag.securityChart(chart = botChart)
                        </div>
                        <div class="space-y-2 border-t lg:border-t-0 lg:border-l border-border pt-4 lg:pt-0 lg:pl-5">
                            <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.threat.botCheck")}</p>
                            <p class="text-3xl font-semibold tracking-tight text-foreground tabular-nums">${report.botCheckTotal()}</p>
                            <p class="text-xs text-muted-foreground leading-relaxed">${localizer.localize("admin.securityCenter.monitor.bots.description")}</p>
                        </div>
                    </div>
                </section>

                <%-- 2. Suspicious IP activities --%>
                <section class="rounded-xl border border-border bg-card p-5 space-y-4">
                    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <div class="flex items-center gap-2.5 flex-wrap">
                            <h2 class="text-base font-semibold text-foreground">${localizer.localize("admin.securityCenter.monitor.ipThrottle.title")}</h2>
                            <span class="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted/40 px-2.5 py-0.5 text-xs font-medium text-foreground">
                                @if(report.ipThrottleStatus() == MonitorStatus.ENABLED)
                                    <span class="size-2 rounded-full bg-emerald-500" aria-hidden="true"></span>
                                    <span>${localizer.localize("common.enabled")}</span>
                                @elseif(report.ipThrottleStatus() == MonitorStatus.MONITORING)
                                    <span class="size-2 rounded-full bg-amber-500" aria-hidden="true"></span>
                                    <span>${localizer.localize("admin.securityCenter.status.monitoring")}</span>
                                @else
                                    <span class="size-2 rounded-full bg-muted-foreground/40" aria-hidden="true"></span>
                                    <span>${localizer.localize("common.disabled")}</span>
                                @endif
                            </span>
                        </div>
                        <div class="flex items-center gap-2 shrink-0 flex-wrap">
                            <a href="${baseUrl}/blocked-ips" class="btn" data-variant="outline">
                                ${localizer.localize("admin.securityCenter.monitor.manageBlockedIps", report.activeBlockedIps())}
                            </a>
                            <a href="${apBase}/ip-throttling" class="btn" data-variant="outline">
                                ${localizer.localize("admin.securityCenter.action.configure")}
                            </a>
                        </div>
                    </div>
                    <div class="grid grid-cols-1 gap-6 lg:grid-cols-4 items-center">
                        <div class="lg:col-span-3 min-w-0">
                            @template.tag.securityChart(chart = ipThrottleChart)
                        </div>
                        <div class="space-y-2 border-t lg:border-t-0 lg:border-l border-border pt-4 lg:pt-0 lg:pl-5">
                            <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.threat.ipThrottle")}</p>
                            <p class="text-3xl font-semibold tracking-tight text-foreground tabular-nums">${report.ipThrottleTotal()}</p>
                            <p class="text-xs text-muted-foreground tabular-nums">
                                ${localizer.localize("admin.securityCenter.monitor.activeBlocksCount", report.activeBlockedIps())}
                            </p>
                        </div>
                    </div>
                </section>

                <%-- 3. Brute-force attempts --%>
                <section class="rounded-xl border border-border bg-card p-5 space-y-4">
                    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <div class="flex items-center gap-2.5 flex-wrap">
                            <h2 class="text-base font-semibold text-foreground">${localizer.localize("admin.securityCenter.monitor.bruteForce.title")}</h2>
                            <span class="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted/40 px-2.5 py-0.5 text-xs font-medium text-foreground">
                                <span class="size-2 rounded-full ${report.bruteForceStatus() == MonitorStatus.ENABLED ? "bg-emerald-500" : "bg-muted-foreground/40"}" aria-hidden="true"></span>
                                <span>${report.bruteForceStatus() == MonitorStatus.ENABLED ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}</span>
                            </span>
                        </div>
                        <a href="${apBase}/brute-force" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                            ${localizer.localize("admin.securityCenter.action.configure")}
                        </a>
                    </div>
                    <div class="grid grid-cols-1 gap-6 lg:grid-cols-4 items-center">
                        <div class="lg:col-span-3 min-w-0">
                            @template.tag.securityChart(chart = bruteForceChart)
                        </div>
                        <div class="space-y-2 border-t lg:border-t-0 lg:border-l border-border pt-4 lg:pt-0 lg:pl-5">
                            <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.threat.bruteForce")}</p>
                            <p class="text-3xl font-semibold tracking-tight text-foreground tabular-nums">${report.bruteForceTotal()}</p>
                            <p class="text-xs text-muted-foreground leading-relaxed">${localizer.localize("admin.securityCenter.monitor.bruteForce.description")}</p>
                        </div>
                    </div>
                </section>

                <%-- 4. Breached credentials detected --%>
                <section class="rounded-xl border border-border bg-card p-5 space-y-4">
                    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <div class="flex items-center gap-2.5 flex-wrap">
                            <h2 class="text-base font-semibold text-foreground">${localizer.localize("admin.securityCenter.monitor.breached.title")}</h2>
                            <span class="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted/40 px-2.5 py-0.5 text-xs font-medium text-foreground">
                                <span class="size-2 rounded-full ${report.hibpStatus() == MonitorStatus.ENABLED ? "bg-emerald-500" : "bg-muted-foreground/40"}" aria-hidden="true"></span>
                                <span>${report.hibpStatus() == MonitorStatus.ENABLED ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}</span>
                            </span>
                        </div>
                        <a href="${apBase}/breached-passwords" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                            ${localizer.localize("admin.securityCenter.action.configure")}
                        </a>
                    </div>
                    <div class="grid grid-cols-1 gap-6 lg:grid-cols-4 items-center">
                        <div class="lg:col-span-3 min-w-0">
                            @template.tag.securityChart(chart = breachedChart)
                        </div>
                        <div class="space-y-3 border-t lg:border-t-0 lg:border-l border-border pt-4 lg:pt-0 lg:pl-5">
                            <div class="flex items-center justify-between gap-2 text-xs">
                                <span class="flex items-center gap-2 text-muted-foreground">
                                    <span class="warden-sc-dot warden-sc-dot-warn" aria-hidden="true"></span>
                                    <span>${localizer.localize("admin.securityCenter.monitor.breached.warnings")}</span>
                                </span>
                                <span class="font-semibold text-foreground tabular-nums">${report.breachedWarnTotal()}</span>
                            </div>
                            <div class="flex items-center justify-between gap-2 text-xs">
                                <span class="flex items-center gap-2 text-muted-foreground">
                                    <span class="warden-sc-dot warden-sc-dot-danger" aria-hidden="true"></span>
                                    <span>${localizer.localize("admin.securityCenter.monitor.breached.blocks")}</span>
                                </span>
                                <span class="font-semibold text-foreground tabular-nums">${report.breachedBlockTotal()}</span>
                            </div>
                            <p class="text-xs text-muted-foreground leading-relaxed">${localizer.localize("admin.securityCenter.monitor.breached.description")}</p>
                        </div>
                    </div>
                </section>
            </div>
        </div>
    `
)
