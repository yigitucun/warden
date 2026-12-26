@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import java.time.Instant
@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.attackprotection.application.SecurityAlertPage
@import com.yigitucun.warden.attackprotection.application.SecurityAlertService
@import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityBadgeCounts
@import com.yigitucun.warden.attackprotection.domain.SecurityAlert
@import com.yigitucun.warden.attackprotection.domain.SecurityAlertSeverity
@import com.yigitucun.warden.attackprotection.domain.SecurityAlertStatus
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param SecurityAlertPage alertPage
@param List<String> availableAlertTypes
@param String selectedStatus = "ALL"
@param String selectedSeverity = "ALL"
@param String selectedAlertType = ""
@param String searchQuery = ""
@param Instant lastUpdated
@param long retentionDays
@param String refreshHref
@param SecurityBadgeCounts badgeCounts

!{String baseUrl = "/admin/realms/" + realm.name() + "/security-center";}
!{String pageUrl = baseUrl + "/alert-history";}
!{String encodedQuery = searchQuery.isEmpty() ? "" : URLEncoder.encode(searchQuery, StandardCharsets.UTF_8);}
!{String encodedType = selectedAlertType.isEmpty() ? "" : URLEncoder.encode(selectedAlertType, StandardCharsets.UTF_8);}
!{String filterParams = "&status=" + selectedStatus + "&severity=" + selectedSeverity + (selectedAlertType.isEmpty() ? "" : "&alertType=" + encodedType) + (searchQuery.isEmpty() ? "" : "&q=" + encodedQuery);}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.securityCenter.tab.alertHistory"),
    wideContent = true,
    content = @`
        <div class="space-y-6">
            @template.pages.admin.securitycenter.header(
                localizer = localizer,
                realm = realm,
                activeTab = "alert-history",
                lastUpdated = lastUpdated,
                retentionDays = retentionDays,
                refreshHref = refreshHref,
                badgeCounts = badgeCounts
            )

            <form method="get" action="${pageUrl}" class="flex flex-wrap items-center gap-2">
                <input type="hidden" name="size" value="${alertPage.pageSize()}">
                <label for="sc-alert-status" class="sr-only">${localizer.localize("admin.securityCenter.alerts.filter.status")}</label>
                <select id="sc-alert-status" name="status" class="select w-auto text-sm" data-size="sm" data-auto-submit="true">
                    <option value="ALL" selected="${"ALL".equals(selectedStatus)}">${localizer.localize("admin.securityCenter.alerts.status.all")}</option>
                    <option value="OPEN" selected="${"OPEN".equals(selectedStatus)}">${localizer.localize("admin.securityCenter.alerts.status.open")}</option>
                    <option value="ACKNOWLEDGED" selected="${"ACKNOWLEDGED".equals(selectedStatus)}">${localizer.localize("admin.securityCenter.alerts.status.acknowledged")}</option>
                    <option value="RESOLVED" selected="${"RESOLVED".equals(selectedStatus)}">${localizer.localize("admin.securityCenter.alerts.status.resolved")}</option>
                </select>

                <label for="sc-alert-severity" class="sr-only">${localizer.localize("admin.securityCenter.alerts.filter.severity")}</label>
                <select id="sc-alert-severity" name="severity" class="select w-auto text-sm" data-size="sm" data-auto-submit="true">
                    <option value="ALL" selected="${"ALL".equals(selectedSeverity)}">${localizer.localize("admin.securityCenter.alerts.severity.all")}</option>
                    <option value="CRITICAL" selected="${"CRITICAL".equals(selectedSeverity)}">${localizer.localize("admin.securityCenter.alerts.severity.critical")}</option>
                    <option value="HIGH" selected="${"HIGH".equals(selectedSeverity)}">${localizer.localize("admin.securityCenter.alerts.severity.high")}</option>
                    <option value="MEDIUM" selected="${"MEDIUM".equals(selectedSeverity)}">${localizer.localize("admin.securityCenter.alerts.severity.medium")}</option>
                    <option value="LOW" selected="${"LOW".equals(selectedSeverity)}">${localizer.localize("admin.securityCenter.alerts.severity.low")}</option>
                </select>

                @if(!availableAlertTypes.isEmpty())
                    <label for="sc-alert-type" class="sr-only">${localizer.localize("admin.securityCenter.alerts.filter.type")}</label>
                    <select id="sc-alert-type" name="alertType" class="select w-auto text-sm" data-size="sm" data-auto-submit="true">
                        <option value="" selected="${selectedAlertType.isEmpty()}">${localizer.localize("admin.securityCenter.alerts.type.all")}</option>
                        @for(String t : availableAlertTypes)
                            <option value="${t}" selected="${t.equals(selectedAlertType)}">${t}</option>
                        @endfor
                    </select>
                @endif

                <label for="sc-alert-search" class="sr-only">${localizer.localize("admin.securityCenter.alerts.searchPlaceholder")}</label>
                <div class="input-group h-8 w-full sm:w-64">
                    <span data-align="inline-start" aria-hidden="true">
                        @template.tag.icon(name = "search", className = "size-3.5 shrink-0")
                    </span>
                    <input id="sc-alert-search"
                           type="search"
                           name="q"
                           value="${searchQuery}"
                           placeholder="${localizer.text("admin.securityCenter.alerts.searchPlaceholder")}"
                           class="text-sm">
                </div>

                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.securityCenter.filter.apply")}</button>
                @if(!"ALL".equals(selectedStatus) || !"ALL".equals(selectedSeverity) || !selectedAlertType.isEmpty() || !searchQuery.isEmpty())
                    <a href="${pageUrl}" class="btn" data-variant="ghost">${localizer.localize("admin.securityCenter.filter.clear")}</a>
                @endif
            </form>

            <div class="rounded-xl border border-border bg-card overflow-hidden">
                @if(alertPage.items().isEmpty())
                    <div class="p-10">
                        @template.components.empty_state(
                            iconName = "shield-check",
                            title = localizer.text("admin.securityCenter.alerts.empty.title"),
                            description = localizer.text("admin.securityCenter.alerts.empty.description"),
                            bordered = false
                        )
                    </div>
                @else
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.securityCenter.alerts.table.severity")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.securityCenter.alerts.table.alert")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.securityCenter.alerts.table.subject")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.securityCenter.alerts.table.count")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.securityCenter.alerts.table.lastSeen")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.securityCenter.alerts.table.status")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(SecurityAlert alert : alertPage.items())
                                    !{String dialogId = "alert-detail-" + alert.id();}
                                    <tr>
                                        <td class="text-left whitespace-nowrap">
                                            @if(alert.severity() == SecurityAlertSeverity.CRITICAL || alert.severity() == SecurityAlertSeverity.HIGH)
                                                @template.tag.statusBadge(variant = "danger", text = alert.severity().name())
                                            @elseif(alert.severity() == SecurityAlertSeverity.MEDIUM)
                                                @template.tag.statusBadge(variant = "warning", text = alert.severity().name())
                                            @else
                                                @template.tag.statusBadge(variant = "info", text = alert.severity().name())
                                            @endif
                                        </td>
                                        <td class="text-left max-w-[20rem]">
                                            <div class="flex flex-col gap-0.5 min-w-0">
                                                <span class="text-sm font-medium text-foreground truncate">${alert.title()}</span>
                                                <span class="text-xs text-muted-foreground truncate">
                                                    ${alert.summary() != null && !alert.summary().isBlank() ? alert.summary() : alert.alertType()}
                                                </span>
                                            </div>
                                        </td>
                                        <td class="text-left whitespace-nowrap">
                                            <div class="flex flex-col gap-0.5 font-mono text-xs text-foreground">
                                                @if(alert.sourceIp() != null && !alert.sourceIp().isBlank())
                                                    <span>${alert.sourceIp()}</span>
                                                @endif
                                                @if(alert.subjectUsername() != null && !alert.subjectUsername().isBlank())
                                                    <span class="text-muted-foreground">${alert.subjectUsername()}</span>
                                                @endif
                                                @if((alert.sourceIp() == null || alert.sourceIp().isBlank()) && (alert.subjectUsername() == null || alert.subjectUsername().isBlank()))
                                                    <span class="text-muted-foreground">—</span>
                                                @endif
                                            </div>
                                        </td>
                                        <td class="text-right text-sm font-medium text-foreground tabular-nums whitespace-nowrap">
                                            ${alert.occurrenceCount()}
                                        </td>
                                        <td class="text-right text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                                            ${AdminLayoutModel.formatTimestamp(alert.lastSeenAt())}
                                        </td>
                                        <td class="text-left whitespace-nowrap">
                                            @if(alert.status() == SecurityAlertStatus.OPEN)
                                                @template.tag.statusBadge(variant = "danger", label = @`${localizer.localize("admin.securityCenter.alerts.status.open")}`)
                                            @elseif(alert.status() == SecurityAlertStatus.ACKNOWLEDGED)
                                                @template.tag.statusBadge(variant = "warning", label = @`${localizer.localize("admin.securityCenter.alerts.status.acknowledged")}`)
                                            @else
                                                @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("admin.securityCenter.alerts.status.resolved")}`)
                                            @endif
                                        </td>
                                        <td class="text-right whitespace-nowrap">
                                            <div class="inline-flex items-center justify-end gap-1">
                                                @if(alert.status() == SecurityAlertStatus.OPEN)
                                                    <form method="post" action="${pageUrl}/${alert.id().toString()}/acknowledge" class="inline-block">
                                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                        <input type="hidden" name="status" value="${selectedStatus}">
                                                        <input type="hidden" name="severity" value="${selectedSeverity}">
                                                        <input type="hidden" name="alertType" value="${selectedAlertType}">
                                                        <input type="hidden" name="q" value="${searchQuery}">
                                                        <input type="hidden" name="page" value="${alertPage.page()}">
                                                        <input type="hidden" name="size" value="${alertPage.pageSize()}">
                                                        <button type="submit" class="btn" data-variant="outline" data-size="xs">
                                                            ${localizer.localize("admin.securityCenter.alerts.action.acknowledge")}
                                                        </button>
                                                    </form>
                                                @endif
                                                @if(alert.status() != SecurityAlertStatus.RESOLVED)
                                                    <form method="post" action="${pageUrl}/${alert.id().toString()}/resolve" class="inline-block">
                                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                        <input type="hidden" name="status" value="${selectedStatus}">
                                                        <input type="hidden" name="severity" value="${selectedSeverity}">
                                                        <input type="hidden" name="alertType" value="${selectedAlertType}">
                                                        <input type="hidden" name="q" value="${searchQuery}">
                                                        <input type="hidden" name="page" value="${alertPage.page()}">
                                                        <input type="hidden" name="size" value="${alertPage.pageSize()}">
                                                        <button type="submit" class="btn" data-variant="ghost" data-size="xs">
                                                            ${localizer.localize("admin.securityCenter.alerts.action.resolve")}
                                                        </button>
                                                    </form>
                                                @endif
                                                <button type="button"
                                                        class="btn"
                                                        data-variant="ghost"
                                                        data-size="xs"
                                                        data-dialog-open="${dialogId}">
                                                    ${localizer.localize("admin.securityCenter.alerts.action.details")}
                                                </button>
                                            </div>
                                        </td>
                                    </tr>
                                @endfor
                            </tbody>
                        </table>
                    </div>

                    @if(alertPage.totalPages() > 1)
                        <div class="border-t border-border px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                            <p class="text-xs text-muted-foreground tabular-nums">
                                ${localizer.localize("admin.audit.pagination.summary", alertPage.page() + 1, Math.max(alertPage.totalPages(), 1), alertPage.totalItems())}
                            </p>
                            <div class="flex items-center gap-2">
                                @if(alertPage.hasPrevious())
                                    <a href="${pageUrl}?page=${alertPage.page() - 1}&size=${alertPage.pageSize()}${filterParams}" class="btn" data-variant="outline">
                                        ${localizer.localize("admin.audit.pagination.previous")}
                                    </a>
                                @else
                                    <button type="button" class="btn" data-variant="outline" disabled>${localizer.localize("admin.audit.pagination.previous")}</button>
                                @endif
                                @if(alertPage.hasNext())
                                    <a href="${pageUrl}?page=${alertPage.page() + 1}&size=${alertPage.pageSize()}${filterParams}" class="btn" data-variant="outline">
                                        ${localizer.localize("admin.audit.pagination.next")}
                                    </a>
                                @else
                                    <button type="button" class="btn" data-variant="outline" disabled>${localizer.localize("admin.audit.pagination.next")}</button>
                                @endif
                            </div>
                        </div>
                    @endif
                @endif
            </div>

            <%-- Alert Details Modals (rendered outside table container) --%>
            @for(SecurityAlert alert : alertPage.items())
                !{String dialogId = "alert-detail-" + alert.id();}
                !{String prettyMeta = SecurityAlertService.prettyFormatMetadata(alert.metadataJson());}
                <dialog id="${dialogId}"
                        class="dialog"
                        aria-labelledby="${dialogId}-title">
                    <div class="sm:max-w-lg">
                        <header>
                            <h2 id="${dialogId}-title">${alert.title()}</h2>
                            <p class="font-mono text-xs text-muted-foreground">${alert.alertType()}</p>
                        </header>
                        <section class="overflow-y-auto space-y-4">
                            <dl class="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
                            <div>
                                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.alerts.detail.firstSeen")}</dt>
                                <dd class="tabular-nums text-foreground">${AdminLayoutModel.formatTimestamp(alert.firstSeenAt())}</dd>
                            </div>
                            <div>
                                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.alerts.detail.lastSeen")}</dt>
                                <dd class="tabular-nums text-foreground">${AdminLayoutModel.formatTimestamp(alert.lastSeenAt())}</dd>
                            </div>
                            <div>
                                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.alerts.detail.sourceIp")}</dt>
                                <dd class="font-mono text-xs text-foreground">${alert.sourceIp() != null ? alert.sourceIp() : "—"}</dd>
                            </div>
                            <div>
                                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.alerts.detail.username")}</dt>
                                <dd class="font-mono text-xs text-foreground">${alert.subjectUsername() != null ? alert.subjectUsername() : "—"}</dd>
                            </div>
                            @if(alert.clientKey() != null && !alert.clientKey().isBlank())
                                <div>
                                    <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.filter.application")}</dt>
                                    <dd class="font-mono text-xs text-foreground">${alert.clientKey()}</dd>
                                </div>
                            @endif
                            <div>
                                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.alerts.table.count")}</dt>
                                <dd class="tabular-nums text-foreground">${alert.occurrenceCount()}</dd>
                            </div>
                            @if(alert.acknowledgedAt() != null)
                                <div>
                                    <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.alerts.detail.acknowledged")}</dt>
                                    <dd class="text-xs text-foreground tabular-nums">${alert.acknowledgedBy() != null ? alert.acknowledgedBy() : "—"} · ${AdminLayoutModel.formatTimestamp(alert.acknowledgedAt())}</dd>
                                </div>
                            @endif
                            @if(alert.resolvedAt() != null)
                                <div>
                                    <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.alerts.detail.resolved")}</dt>
                                    <dd class="text-xs text-foreground tabular-nums">${alert.resolvedBy() != null ? alert.resolvedBy() : "—"} · ${AdminLayoutModel.formatTimestamp(alert.resolvedAt())}</dd>
                                </div>
                            @endif
                        </dl>
                        @if(alert.summary() != null && !alert.summary().isBlank())
                            <div class="space-y-1">
                                <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.alerts.detail.summary")}</p>
                                <p class="text-sm text-foreground">${alert.summary()}</p>
                            </div>
                        @endif
                        @if(!prettyMeta.isEmpty())
                            <div class="space-y-1">
                                <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.securityCenter.alerts.detail.metadata")}</p>
                                <pre class="rounded-lg border border-border bg-muted/50 p-3 font-mono text-xs text-foreground overflow-x-auto max-h-56 whitespace-pre-wrap break-words"><code>${prettyMeta}</code></pre>
                            </div>
                        @endif
                        </section>
                        <footer>
                            <button type="button" class="btn" data-variant="outline" data-dialog-close>
                                ${localizer.localize("common.close")}
                            </button>
                        </footer>
                        <button type="button"
                                class="btn"
                                data-variant="ghost"
                                data-size="icon-sm"
                                aria-label="${localizer.text("common.close")}"
                                data-dialog-close>
                            @template.tag.icon(name = "close")
                        </button>
                    </div>
                </dialog>
            @endfor
        </div>
    `
)
