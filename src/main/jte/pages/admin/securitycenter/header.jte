@import java.time.Instant
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityBadgeCounts
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param Realm realm
@param String activeTab
@param Instant lastUpdated
@param long retentionDays
@param String refreshHref
@param SecurityBadgeCounts badgeCounts

!{String baseUrl = "/admin/realms/" + realm.name() + "/security-center";}

<div class="space-y-5">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <h1 class="text-2xl font-semibold tracking-tight text-foreground">${localizer.localize("admin.securityCenter.title")}</h1>
            <p class="text-sm text-muted-foreground tabular-nums">
                ${localizer.localize("admin.securityCenter.lastUpdated", AdminLayoutModel.formatUtcTimestampVerbose(lastUpdated))}
            </p>
        </div>
        <div class="flex items-center gap-1.5 shrink-0 self-start">
            <div class="relative" data-sc-popover-root="true">
                <button type="button"
                        class="btn"
                        data-variant="outline"
                        data-size="icon-sm"
                        data-sc-popover-trigger="true"
                        aria-expanded="false"
                        aria-label="${localizer.text("admin.securityCenter.info.aria")}"
                        title="${localizer.text("admin.securityCenter.info.aria")}">
                    @template.tag.icon(name = "info", className = "size-4 shrink-0")
                </button>
                <div class="warden-sc-popover w-72 p-3.5 text-xs space-y-1.5"
                     data-sc-popover-panel="true"
                     data-align="end"
                     role="dialog"
                     aria-label="${localizer.text("admin.securityCenter.info.title")}"
                     hidden>
                    <p class="font-semibold text-foreground">${localizer.localize("admin.securityCenter.info.title")}</p>
                    <p class="text-muted-foreground leading-relaxed">
                        ${localizer.localize("admin.securityCenter.info.body", retentionDays)}
                    </p>
                </div>
            </div>
            <a href="${refreshHref}"
               class="btn"
               data-variant="outline"
               data-size="icon-sm"
               aria-label="${localizer.text("admin.securityCenter.refresh.aria")}"
               title="${localizer.text("admin.securityCenter.refresh.aria")}">
                @template.tag.icon(name = "refresh-cw", className = "size-4 shrink-0")
            </a>
        </div>
    </div>

    <nav aria-label="${localizer.text("admin.securityCenter.tabs.aria")}" class="border-b border-border overflow-x-auto">
        <div class="flex items-center gap-6 min-w-max">
            <a href="${baseUrl}"
               aria-current="${"overview".equals(activeTab) ? "page" : null}"
               class="inline-flex items-center gap-2 pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"overview".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                <span>${localizer.localize("admin.securityCenter.tab.overview")}</span>
            </a>
            <a href="${baseUrl}/threat-monitoring"
               aria-current="${"threat-monitoring".equals(activeTab) ? "page" : null}"
               class="inline-flex items-center gap-2 pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"threat-monitoring".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                <span>${localizer.localize("admin.securityCenter.tab.threatMonitoring")}</span>
            </a>
            <a href="${baseUrl}/blocked-ips"
               aria-current="${"blocked-ips".equals(activeTab) ? "page" : null}"
               class="inline-flex items-center gap-2 pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"blocked-ips".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                <span>${localizer.localize("admin.securityCenter.tab.blockedIps")}</span>
                @if(badgeCounts.activeBlockedIps() > 0)
                    <span class="badge tabular-nums" data-variant="secondary">${badgeCounts.activeBlockedIps()}</span>
                @endif
            </a>
            <a href="${baseUrl}/alert-history"
               aria-current="${"alert-history".equals(activeTab) ? "page" : null}"
               class="inline-flex items-center gap-2 pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"alert-history".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                <span>${localizer.localize("admin.securityCenter.tab.alertHistory")}</span>
                @if(badgeCounts.openAlerts() > 0)
                    <span class="badge tabular-nums" data-variant="destructive">${badgeCounts.openAlerts()}</span>
                @endif
            </a>
        </div>
    </nav>
</div>
