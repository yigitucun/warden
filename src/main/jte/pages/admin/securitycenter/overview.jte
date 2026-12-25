@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.admin.web.SecurityChartModel
@import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityCenterOverviewReport
@import com.yigitucun.warden.attackprotection.application.SecurityCenterService.TopEntityRow
@import com.yigitucun.warden.attackprotection.application.SecurityCenterService.TopIpRow
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param SecurityCenterOverviewReport report
@param long retentionDays
@param String refreshHref
@param SecurityChartModel threatsChart
@param SecurityChartModel loginChart
@param SecurityChartModel signupChart

!{String baseUrl = "/admin/realms/" + realm.name() + "/security-center";}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.securityCenter.title"),
    wideContent = true,
    content = @`
        <div class="space-y-6">
            @template.pages.admin.securitycenter.header(
                localizer = localizer,
                realm = realm,
                activeTab = "overview",
                lastUpdated = report.lastUpdated(),
                retentionDays = retentionDays,
                refreshHref = refreshHref,
                badgeCounts = report.badgeCounts()
            )

            @template.pages.admin.securitycenter.filterBar(
                localizer = localizer,
                actionUrl = baseUrl,
                selectedRange = report.range(),
                selectedClientKeys = report.selectedClientKeys(),
                selectedConnectionKeys = report.selectedConnectionKeys(),
                filterOptions = report.filterOptions(),
                hasActiveFilters = report.hasActiveFilters()
            )

            <%-- Top asymmetric grid: Threat behavior types + Threat behavior trends --%>
            <div class="grid grid-cols-1 gap-6 lg:grid-cols-4">
                <section class="rounded-xl border border-border bg-card p-5 flex flex-col justify-between gap-5 min-w-0">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.securityCenter.overview.threatTypes")}</h2>
                    <div class="text-center py-2">
                        <p class="text-4xl font-semibold tracking-tight text-foreground tabular-nums">${report.totalThreats()}</p>
                        <p class="text-xs text-muted-foreground mt-1">${localizer.localize("admin.securityCenter.overview.threatsLabel")}</p>
                    </div>
                    <ul class="space-y-2 text-xs">
                        <li class="flex items-center justify-between gap-2">
                            <span class="flex items-center gap-2 text-muted-foreground min-w-0">
                                <span class="warden-sc-dot warden-sc-dot-1" aria-hidden="true"></span>
                                <span class="truncate">${localizer.localize("admin.securityCenter.threat.ipThrottle")}</span>
                            </span>
                            <span class="font-medium text-foreground tabular-nums">${report.ipThrottleTotal()}</span>
                        </li>
                        <li class="flex items-center justify-between gap-2">
                            <span class="flex items-center gap-2 text-muted-foreground min-w-0">
                                <span class="warden-sc-dot warden-sc-dot-2" aria-hidden="true"></span>
                                <span class="truncate">${localizer.localize("admin.securityCenter.threat.bruteForce")}</span>
                            </span>
                            <span class="font-medium text-foreground tabular-nums">${report.bruteForceTotal()}</span>
                        </li>
                        <li class="flex items-center justify-between gap-2">
                            <span class="flex items-center gap-2 text-muted-foreground min-w-0">
                                <span class="warden-sc-dot warden-sc-dot-3" aria-hidden="true"></span>
                                <span class="truncate">${localizer.localize("admin.securityCenter.threat.botCheck")}</span>
                            </span>
                            <span class="font-medium text-foreground tabular-nums">${report.botCheckTotal()}</span>
                        </li>
                        <li class="flex items-center justify-between gap-2">
                            <span class="flex items-center gap-2 text-muted-foreground min-w-0">
                                <span class="warden-sc-dot warden-sc-dot-4" aria-hidden="true"></span>
                                <span class="truncate">${localizer.localize("admin.securityCenter.threat.mfaFailure")}</span>
                            </span>
                            <span class="font-medium text-foreground tabular-nums">${report.mfaFailureTotal()}</span>
                        </li>
                        <li class="flex items-center justify-between gap-2">
                            <span class="flex items-center gap-2 text-muted-foreground min-w-0">
                                <span class="warden-sc-dot warden-sc-dot-5" aria-hidden="true"></span>
                                <span class="truncate">${localizer.localize("admin.securityCenter.threat.breachedPasswords")}</span>
                            </span>
                            <span class="font-medium text-foreground tabular-nums">${report.breachedPasswordTotal()}</span>
                        </li>
                    </ul>
                </section>

                <section class="rounded-xl border border-border bg-card p-5 lg:col-span-3 space-y-4 min-w-0">
                    <div class="flex items-center justify-between gap-2">
                        <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.securityCenter.overview.threatTrends")}</h2>
                    </div>
                    @template.tag.securityChart(chart = threatsChart)
                </section>
            </div>

            <%-- Middle 3-column breakdown: Applications, Connections, IP Addresses --%>
            <div class="grid grid-cols-1 gap-6 md:grid-cols-3">
                <section class="rounded-xl border border-border bg-card p-5 space-y-4 min-w-0">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.securityCenter.overview.applications")}</h2>
                    @if(report.topApplications().isEmpty())
                        <p class="py-10 text-center text-sm text-muted-foreground">${localizer.localize("admin.securityCenter.common.noData")}</p>
                    @else
                        <ul class="space-y-3">
                            @for(TopEntityRow row : report.topApplications())
                                <li class="space-y-1.5 min-w-0">
                                    <div class="flex items-center justify-between gap-2 text-xs">
                                        <span class="truncate font-medium text-foreground" title="${row.key()}">${row.label()}</span>
                                        <span class="tabular-nums text-muted-foreground shrink-0">${row.count()}</span>
                                    </div>
                                    <div class="progress" role="presentation">
                                        <span class="rounded-full" style="width: ${row.sharePercent()}%; background-color: var(--warden-chart-1);"></span>
                                    </div>
                                </li>
                            @endfor
                        </ul>
                    @endif
                </section>

                <section class="rounded-xl border border-border bg-card p-5 space-y-4 min-w-0">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.securityCenter.overview.connections")}</h2>
                    @if(report.topConnections().isEmpty())
                        <p class="py-10 text-center text-sm text-muted-foreground">${localizer.localize("admin.securityCenter.common.noData")}</p>
                    @else
                        <ul class="space-y-3">
                            @for(TopEntityRow row : report.topConnections())
                                <li class="space-y-1.5 min-w-0">
                                    <div class="flex items-center justify-between gap-2 text-xs">
                                        <span class="truncate font-medium text-foreground" title="${row.key()}">${row.label()}</span>
                                        <span class="tabular-nums text-muted-foreground shrink-0">${row.count()}</span>
                                    </div>
                                    <div class="progress" role="presentation">
                                        <span class="rounded-full" style="width: ${row.sharePercent()}%; background-color: var(--warden-chart-1);"></span>
                                    </div>
                                </li>
                            @endfor
                        </ul>
                    @endif
                </section>

                <section class="rounded-xl border border-border bg-card p-5 space-y-4 min-w-0">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.securityCenter.overview.ipAddresses")}</h2>
                    @if(report.topIpAddresses().isEmpty())
                        <p class="py-10 text-center text-sm text-muted-foreground">${localizer.localize("admin.securityCenter.common.noData")}</p>
                    @else
                        <ul class="space-y-3">
                            @for(TopIpRow row : report.topIpAddresses())
                                !{String encodedIp = URLEncoder.encode(row.ipAddress(), StandardCharsets.UTF_8);}
                                <li class="space-y-1.5 min-w-0">
                                    <div class="flex items-center justify-between gap-2 text-xs">
                                        <div class="flex items-center gap-1.5 min-w-0">
                                            <a href="${baseUrl}/alert-history?q=${encodedIp}"
                                               class="font-mono text-foreground hover:underline truncate">
                                                ${row.ipAddress()}
                                            </a>
                                            @if(row.activelyBlocked())
                                                @template.tag.statusBadge(variant = "danger", extraClass = "shrink-0", label = @`${localizer.localize("admin.securityCenter.badge.blocked")}`)
                                            @endif
                                        </div>
                                        <span class="tabular-nums text-muted-foreground shrink-0">${row.count()}</span>
                                    </div>
                                    <div class="progress" role="presentation">
                                        <span class="rounded-full" style="width: ${row.sharePercent()}%; background-color: ${row.activelyBlocked() ? "var(--warden-chart-danger)" : "var(--warden-chart-1)"};"></span>
                                    </div>
                                </li>
                            @endfor
                        </ul>
                    @endif
                </section>
            </div>

            <%-- Authentication section --%>
            <div class="space-y-4 pt-2">
                <h2 class="text-lg font-semibold tracking-tight text-foreground">${localizer.localize("admin.securityCenter.overview.authentication")}</h2>
                <div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
                    <section class="rounded-xl border border-border bg-card p-5 space-y-4 min-w-0">
                        <div class="flex items-center justify-between gap-2">
                            <h3 class="text-sm font-semibold text-foreground">${localizer.localize("admin.securityCenter.overview.loginAttempts")}</h3>
                            <span class="text-xs text-muted-foreground tabular-nums">
                                ${localizer.localize("admin.securityCenter.overview.succeededFailed", report.loginSuccessTotal(), report.loginFailureTotal())}
                            </span>
                        </div>
                        @template.tag.securityChart(chart = loginChart)
                    </section>

                    <section class="rounded-xl border border-border bg-card p-5 space-y-4 min-w-0">
                        <div class="flex items-center justify-between gap-2">
                            <h3 class="text-sm font-semibold text-foreground">${localizer.localize("admin.securityCenter.overview.signupAttempts")}</h3>
                            <span class="text-xs text-muted-foreground tabular-nums">
                                ${localizer.localize("admin.securityCenter.overview.succeededFailed", report.signupSuccessTotal(), report.signupFailureTotal())}
                            </span>
                        </div>
                        @template.tag.securityChart(chart = signupChart)
                    </section>
                </div>
            </div>
        </div>
    `
)
