@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.audit.application.ActivityRange
@import com.yigitucun.warden.audit.application.RealmActivityReport
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param long totalUsersCount
@param long totalClientsCount
@param long activeSessionsCount
@param long identityProvidersCount
@param RealmActivityReport activity
@param String activityChartJson

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.overview.title"),
    includeCharts = true,
    content = @`
        <div class="space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.overview.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.overview.description")}</p>
            </div>

            <%-- Summary metrics in a single unified card --%>
            <section class="rounded-xl border bg-card" aria-label="${localizer.text("admin.activity.summary.aria")}">
                <div class="grid grid-cols-1 divide-y sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
                    <div class="p-5 space-y-1">
                        <p class="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                            ${localizer.localize("admin.activity.metric.totalUsers")}
                        </p>
                        <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${totalUsersCount}</p>
                    </div>
                    <div class="p-5 space-y-1 sm:border-l lg:border-l-0">
                        <p class="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                            ${localizer.localize("admin.activity.metric.oauth2Clients")}
                        </p>
                        <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${totalClientsCount}</p>
                    </div>
                    <div class="p-5 space-y-1 sm:border-t lg:border-t-0">
                        <p class="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                            ${localizer.localize("admin.activity.metric.activeSessions")}
                        </p>
                        <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${activeSessionsCount}</p>
                    </div>
                    <div class="p-5 space-y-1 sm:border-t sm:border-l lg:border-t-0 lg:border-l-0">
                        <p class="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                            ${localizer.localize("admin.activity.metric.identityProviders")}
                        </p>
                        <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${identityProvidersCount}</p>
                    </div>
                </div>
            </section>

            <%-- Activity section header & range selector --%>
            <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-0.5">
                    <h2 class="text-lg font-semibold tracking-tight">${localizer.localize("admin.activity.heading")}</h2>
                    <p class="text-sm text-muted-foreground">
                        ${localizer.text("admin.activity.subheading", layout.activeRealm().displayName() != null ? layout.activeRealm().displayName() : layout.activeRealm().name())}
                    </p>
                </div>

                <nav class="inline-flex items-center rounded-lg border bg-card p-1 self-start sm:self-auto"
                     aria-label="${localizer.text("admin.activity.range.aria")}">
                    <a href="/admin?realm=${layout.activeRealm().name()}&range=${ActivityRange.DAYS_7.paramValue()}"
                       class="px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${activity.range() == ActivityRange.DAYS_7 ? "bg-accent text-accent-foreground" : "text-muted-foreground hover:text-foreground"}"
                       aria-current="${activity.range() == ActivityRange.DAYS_7 ? "page" : null}">
                        ${localizer.localize("admin.activity.range.7d")}
                    </a>
                    <a href="/admin?realm=${layout.activeRealm().name()}&range=${ActivityRange.DAYS_30.paramValue()}"
                       class="px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${activity.range() == ActivityRange.DAYS_30 ? "bg-accent text-accent-foreground" : "text-muted-foreground hover:text-foreground"}"
                       aria-current="${activity.range() == ActivityRange.DAYS_30 ? "page" : null}">
                        ${localizer.localize("admin.activity.range.30d")}
                    </a>
                    <a href="/admin?realm=${layout.activeRealm().name()}&range=${ActivityRange.DAYS_90.paramValue()}"
                       class="px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${activity.range() == ActivityRange.DAYS_90 ? "bg-accent text-accent-foreground" : "text-muted-foreground hover:text-foreground"}"
                       aria-current="${activity.range() == ActivityRange.DAYS_90 ? "page" : null}">
                        ${localizer.localize("admin.activity.range.90d")}
                    </a>
                </nav>
            </div>

            <%-- Chart 1: Daily Active Users (full width) --%>
            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="flex items-start justify-between gap-4">
                    <div class="space-y-1">
                        <h3 class="text-sm font-medium text-muted-foreground">${localizer.localize("admin.activity.chart.dau")}</h3>
                        <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${activity.totalDailyActiveUsers()}</p>
                    </div>
                </div>
                <p class="sr-only">
                    ${localizer.text("admin.activity.chart.dau.srSummary", activity.totalDailyActiveUsers(), activity.range().days())}
                </p>
                <div class="chart h-56 aspect-auto">
                    <canvas role="img"
                            aria-label="${localizer.text("admin.activity.chart.dau")}"
                            data-activity-chart="dau"
                            data-chart-color="var(--chart-1)"></canvas>
                </div>
            </section>

            <%-- Charts 2 & 3: Successful Logins & Signups (2 columns) --%>
            <div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4 min-w-0">
                    <div class="flex items-start justify-between gap-4">
                        <div class="space-y-1">
                            <h3 class="text-sm font-medium text-muted-foreground">${localizer.localize("admin.activity.chart.successfulLogins")}</h3>
                            <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${activity.totalSuccessfulLogins()}</p>
                        </div>
                    </div>
                    <p class="sr-only">
                        ${localizer.text("admin.activity.chart.successfulLogins.srSummary", activity.totalSuccessfulLogins(), activity.range().days())}
                    </p>
                    <div class="chart h-52 aspect-auto">
                        <canvas role="img"
                                aria-label="${localizer.text("admin.activity.chart.successfulLogins")}"
                                data-activity-chart="successfulLogins"
                                data-chart-color="var(--chart-1)"></canvas>
                    </div>
                </section>

                <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4 min-w-0">
                    <div class="flex items-start justify-between gap-4">
                        <div class="space-y-1">
                            <h3 class="text-sm font-medium text-muted-foreground">${localizer.localize("admin.activity.chart.signups")}</h3>
                            <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${activity.totalSignups()}</p>
                        </div>
                        <a href="/admin/realms/${layout.activeRealm().name()}/audit-logs?action=USER_REGISTERED"
                           class="text-xs font-medium text-primary hover:underline whitespace-nowrap">
                            ${localizer.localize("admin.activity.viewLogs")} &rarr;
                        </a>
                    </div>
                    <p class="sr-only">
                        ${localizer.text("admin.activity.chart.signups.srSummary", activity.totalSignups(), activity.range().days())}
                    </p>
                    <div class="chart h-52 aspect-auto">
                        <canvas role="img"
                                aria-label="${localizer.text("admin.activity.chart.signups")}"
                                data-activity-chart="signups"
                                data-chart-color="var(--chart-1)"></canvas>
                    </div>
                </section>
            </div>

            <%-- Chart 4: Failed Logins (full width) --%>
            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="flex items-start justify-between gap-4">
                    <div class="space-y-1">
                        <h3 class="text-sm font-medium text-muted-foreground">${localizer.localize("admin.activity.chart.failedLogins")}</h3>
                        <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${activity.totalFailedLogins()}</p>
                    </div>
                    <a href="/admin/realms/${layout.activeRealm().name()}/audit-logs?action=LOGIN_FAILURE"
                       class="text-xs font-medium text-primary hover:underline whitespace-nowrap">
                        ${localizer.localize("admin.activity.viewLogs")} &rarr;
                    </a>
                </div>
                <p class="sr-only">
                    ${localizer.text("admin.activity.chart.failedLogins.srSummary", activity.totalFailedLogins(), activity.range().days())}
                </p>
                <div class="chart h-56 aspect-auto">
                    <canvas role="img"
                            aria-label="${localizer.text("admin.activity.chart.failedLogins")}"
                            data-activity-chart="failedLogins"
                            data-chart-color="var(--chart-1)"></canvas>
                </div>
            </section>

            <script type="application/json" id="activity-chart-data">$unsafe{activityChartJson}</script>
        </div>
    `
)
