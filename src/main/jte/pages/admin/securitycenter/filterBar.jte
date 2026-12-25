@import java.util.List
@import com.yigitucun.warden.attackprotection.application.SecurityCenterService.FilterOption
@import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityFilterOptions
@import com.yigitucun.warden.attackprotection.domain.SecurityTimeRange
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String actionUrl
@param SecurityTimeRange selectedRange
@param List<String> selectedClientKeys
@param List<String> selectedConnectionKeys
@param SecurityFilterOptions filterOptions
@param boolean hasActiveFilters

<form method="get" action="${actionUrl}" class="flex flex-wrap items-center gap-2">
    <label for="sc-range-select" class="sr-only">${localizer.localize("admin.securityCenter.filter.range.label")}</label>
    <select id="sc-range-select"
            name="range"
            class="select w-auto min-w-[9.5rem] text-sm"
            data-size="sm"
            data-auto-submit="true">
        <option value="${SecurityTimeRange.LAST_24H.paramValue()}" selected="${selectedRange == SecurityTimeRange.LAST_24H}">
            ${localizer.localize("admin.securityCenter.range.24h")}
        </option>
        <option value="${SecurityTimeRange.LAST_7D.paramValue()}" selected="${selectedRange == SecurityTimeRange.LAST_7D}">
            ${localizer.localize("admin.securityCenter.range.7d")}
        </option>
        <option value="${SecurityTimeRange.LAST_30D.paramValue()}" selected="${selectedRange == SecurityTimeRange.LAST_30D}">
            ${localizer.localize("admin.securityCenter.range.30d")}
        </option>
        <option value="${SecurityTimeRange.LAST_90D.paramValue()}" selected="${selectedRange == SecurityTimeRange.LAST_90D}">
            ${localizer.localize("admin.securityCenter.range.90d")}
        </option>
    </select>

    <%-- Application Multi-Select Popover --%>
    <div class="relative" data-sc-popover-root="true">
        <button type="button"
                class="btn"
                data-variant="outline"
                data-sc-popover-trigger="true"
                aria-expanded="false"
                aria-haspopup="true">
            <span>${localizer.localize("admin.securityCenter.filter.application")}</span>
            <span data-sc-multiselect-badge="true"
                  class="badge tabular-nums ${selectedClientKeys.isEmpty() ? "hidden" : ""}"
                  data-variant="secondary">${selectedClientKeys.size()}</span>
            @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 text-muted-foreground", dataIcon = "inline-end")
        </button>
        <div class="warden-sc-popover w-80 overflow-hidden"
             data-sc-popover-panel="true"
             data-align="start"
             hidden>
            <div class="border-b border-border p-2">
                <label for="sc-app-filter-search" class="sr-only">${localizer.localize("admin.securityCenter.filter.searchPlaceholder")}</label>
                <div class="input-group h-8 w-full">
                    <span data-align="inline-start" aria-hidden="true">
                        @template.tag.icon(name = "search", className = "size-3.5 shrink-0")
                    </span>
                    <input id="sc-app-filter-search"
                           type="search"
                           autocomplete="off"
                           data-sc-multiselect-search="true"
                           placeholder="${localizer.text("admin.securityCenter.filter.searchApplications")}"
                           class="text-xs">
                </div>
            </div>
            <div class="max-h-60 overflow-y-auto p-1.5 space-y-0.5">
                @for(FilterOption opt : filterOptions.applications())
                    <label data-sc-option-item="true"
                           data-sc-search="${opt.label() + " " + opt.key()}"
                           class="flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm hover:bg-accent cursor-pointer">
                        <input type="checkbox"
                               name="clientKey"
                               value="${opt.key()}"
                               checked="${selectedClientKeys.contains(opt.key())}"
                               data-sc-option-checkbox="true"
                               class="input">
                        <span class="min-w-0 flex-1 truncate text-foreground">${opt.label()}</span>
                        <span class="font-mono text-[11px] text-muted-foreground truncate max-w-[8rem]">${opt.key()}</span>
                    </label>
                @endfor
                <p data-sc-option-empty="true"
                   class="px-2 py-4 text-center text-xs text-muted-foreground ${filterOptions.applications().isEmpty() ? "" : "hidden"}">
                    ${localizer.localize("admin.securityCenter.filter.noMatches")}
                </p>
            </div>
            <div class="border-t border-border bg-muted/30 px-3 py-2 flex items-center justify-between gap-2">
                <span data-sc-multiselect-summary="true"
                      data-summary-template="${localizer.text("admin.securityCenter.filter.selectedCount")}"
                      class="text-xs text-muted-foreground tabular-nums">
                    ${localizer.localize("admin.securityCenter.filter.selectedCount", selectedClientKeys.size(), filterOptions.applications().size())}
                </span>
                <div class="flex items-center gap-1.5">
                    <button type="button" class="btn" data-variant="ghost" data-size="xs" data-sc-multiselect-clear="true">
                        ${localizer.localize("admin.securityCenter.filter.clear")}
                    </button>
                    <button type="submit" class="btn" data-variant="primary" data-size="xs">
                        ${localizer.localize("admin.securityCenter.filter.apply")}
                    </button>
                </div>
            </div>
        </div>
    </div>

    <%-- Connection Multi-Select Popover --%>
    <div class="relative" data-sc-popover-root="true">
        <button type="button"
                class="btn"
                data-variant="outline"
                data-sc-popover-trigger="true"
                aria-expanded="false"
                aria-haspopup="true">
            <span>${localizer.localize("admin.securityCenter.filter.connection")}</span>
            <span data-sc-multiselect-badge="true"
                  class="badge tabular-nums ${selectedConnectionKeys.isEmpty() ? "hidden" : ""}"
                  data-variant="secondary">${selectedConnectionKeys.size()}</span>
            @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 text-muted-foreground", dataIcon = "inline-end")
        </button>
        <div class="warden-sc-popover w-80 overflow-hidden"
             data-sc-popover-panel="true"
             data-align="start"
             hidden>
            <div class="border-b border-border p-2">
                <label for="sc-conn-filter-search" class="sr-only">${localizer.localize("admin.securityCenter.filter.searchPlaceholder")}</label>
                <div class="input-group h-8 w-full">
                    <span data-align="inline-start" aria-hidden="true">
                        @template.tag.icon(name = "search", className = "size-3.5 shrink-0")
                    </span>
                    <input id="sc-conn-filter-search"
                           type="search"
                           autocomplete="off"
                           data-sc-multiselect-search="true"
                           placeholder="${localizer.text("admin.securityCenter.filter.searchConnections")}"
                           class="text-xs">
                </div>
            </div>
            <div class="max-h-60 overflow-y-auto p-1.5 space-y-0.5">
                @for(FilterOption opt : filterOptions.connections())
                    <label data-sc-option-item="true"
                           data-sc-search="${opt.label() + " " + opt.key()}"
                           class="flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm hover:bg-accent cursor-pointer">
                        <input type="checkbox"
                               name="connectionKey"
                               value="${opt.key()}"
                               checked="${selectedConnectionKeys.contains(opt.key())}"
                               data-sc-option-checkbox="true"
                               class="input">
                        <span class="min-w-0 flex-1 truncate text-foreground">${opt.label()}</span>
                        <span class="font-mono text-[11px] text-muted-foreground truncate max-w-[8rem]">${opt.key()}</span>
                    </label>
                @endfor
                <p data-sc-option-empty="true"
                   class="px-2 py-4 text-center text-xs text-muted-foreground ${filterOptions.connections().isEmpty() ? "" : "hidden"}">
                    ${localizer.localize("admin.securityCenter.filter.noMatches")}
                </p>
            </div>
            <div class="border-t border-border bg-muted/30 px-3 py-2 flex items-center justify-between gap-2">
                <span data-sc-multiselect-summary="true"
                      data-summary-template="${localizer.text("admin.securityCenter.filter.selectedCount")}"
                      class="text-xs text-muted-foreground tabular-nums">
                    ${localizer.localize("admin.securityCenter.filter.selectedCount", selectedConnectionKeys.size(), filterOptions.connections().size())}
                </span>
                <div class="flex items-center gap-1.5">
                    <button type="button" class="btn" data-variant="ghost" data-size="xs" data-sc-multiselect-clear="true">
                        ${localizer.localize("admin.securityCenter.filter.clear")}
                    </button>
                    <button type="submit" class="btn" data-variant="primary" data-size="xs">
                        ${localizer.localize("admin.securityCenter.filter.apply")}
                    </button>
                </div>
            </div>
        </div>
    </div>

    @if(hasActiveFilters)
        <a href="${actionUrl}" class="btn" data-variant="ghost">
            ${localizer.localize("admin.securityCenter.filter.clearFilters")}
        </a>
    @endif
</form>
