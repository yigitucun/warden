@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import java.time.Instant
@import java.util.Set
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.attackprotection.application.SecurityCenterService.SecurityBadgeCounts
@import com.yigitucun.warden.attackprotection.application.SecurityIpBlockPage
@import com.yigitucun.warden.attackprotection.domain.IpBlockSource
@import com.yigitucun.warden.attackprotection.domain.SecurityIpBlock
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param SecurityIpBlockPage blockPage
@param Set<String> allowlistedIps
@param String searchQuery = ""
@param String selectedSource = "ALL"
@param boolean activeOnly = true
@param Instant lastUpdated
@param long retentionDays
@param String refreshHref
@param SecurityBadgeCounts badgeCounts
@param boolean openBlockModal = false
@param String formIpAddress = ""
@param String formReason = ""
@param String formDuration = "24h"
@param String formError = null
@param String allowlistWarning = null

!{String baseUrl = "/admin/realms/" + realm.name() + "/security-center";}
!{String pageUrl = baseUrl + "/blocked-ips";}
!{String encodedQuery = searchQuery.isEmpty() ? "" : URLEncoder.encode(searchQuery, StandardCharsets.UTF_8);}
!{String filterParams = "&source=" + selectedSource + "&activeOnly=" + activeOnly + (searchQuery.isEmpty() ? "" : "&q=" + encodedQuery);}
!{Instant nowInstant = lastUpdated != null ? lastUpdated : Instant.now();}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.securityCenter.tab.blockedIps"),
    wideContent = true,
    content = @`
        <div class="space-y-6">
            @template.pages.admin.securitycenter.header(
                localizer = localizer,
                realm = realm,
                activeTab = "blocked-ips",
                lastUpdated = lastUpdated,
                retentionDays = retentionDays,
                refreshHref = refreshHref,
                badgeCounts = badgeCounts
            )

            @if(allowlistWarning != null && !allowlistWarning.isBlank())
                <div role="status" class="alert border-amber-500/40 bg-amber-500/10">
                    @template.tag.icon(name = "alert-triangle", className = "size-4 shrink-0 text-amber-600 dark:text-amber-400")
                    <h2>${localizer.localize("admin.securityCenter.blockedIps.allowlistWarningTitle")}</h2>
                    <section>${allowlistWarning}</section>
                </div>
            @endif

            <div class="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                <form method="get" action="${pageUrl}" class="flex flex-wrap items-center gap-2 min-w-0">
                    <input type="hidden" name="size" value="${blockPage.pageSize()}">
                    <label for="sc-ip-search" class="sr-only">${localizer.localize("admin.securityCenter.blockedIps.searchPlaceholder")}</label>
                    <div class="input-group h-8 w-full sm:w-64">
                        <span data-align="inline-start" aria-hidden="true">
                            @template.tag.icon(name = "search", className = "size-3.5 shrink-0")
                        </span>
                        <input id="sc-ip-search"
                               type="search"
                               name="q"
                               value="${searchQuery}"
                               placeholder="${localizer.text("admin.securityCenter.blockedIps.searchPlaceholder")}"
                               class="text-sm">
                    </div>
                    <label for="sc-ip-source" class="sr-only">${localizer.localize("admin.securityCenter.blockedIps.sourceFilter")}</label>
                    <select id="sc-ip-source" name="source" class="select w-auto text-sm" data-size="sm" data-auto-submit="true">
                        <option value="ALL" selected="${"ALL".equals(selectedSource)}">${localizer.localize("admin.securityCenter.blockedIps.source.all")}</option>
                        <option value="AUTO" selected="${"AUTO".equals(selectedSource)}">${localizer.localize("admin.securityCenter.blockedIps.source.auto")}</option>
                        <option value="MANUAL" selected="${"MANUAL".equals(selectedSource)}">${localizer.localize("admin.securityCenter.blockedIps.source.manual")}</option>
                    </select>
                    <label class="inline-flex items-center gap-2 text-sm text-foreground px-1">
                        <input type="hidden" name="filter" value="1">
                        <input type="checkbox"
                               name="activeOnly"
                               value="true"
                               checked="${activeOnly}"
                               data-auto-submit="true"
                               class="input">
                        <span class="whitespace-nowrap">${localizer.localize("admin.securityCenter.blockedIps.activeOnly")}</span>
                    </label>
                    <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.securityCenter.filter.apply")}</button>
                    @if(!searchQuery.isEmpty() || !"ALL".equals(selectedSource) || !activeOnly)
                        <a href="${pageUrl}" class="btn" data-variant="ghost">${localizer.localize("admin.securityCenter.filter.clear")}</a>
                    @endif
                </form>

                <button type="button"
                        class="btn shrink-0 self-start lg:self-auto"
                        data-variant="primary"
                        data-dialog-open="block-ip-dialog">
                    @template.tag.icon(name = "ban", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.securityCenter.blockedIps.action.blockIp")}</span>
                </button>
            </div>

            <div class="rounded-xl border border-border bg-card overflow-hidden">
                @if(blockPage.items().isEmpty())
                    <div class="p-8">
                        @template.components.empty_state(
                            iconName = "shield-check",
                            title = localizer.text("admin.securityCenter.blockedIps.empty.title"),
                            description = localizer.text("admin.securityCenter.blockedIps.empty.description"),
                            bordered = false
                        )
                    </div>
                @else
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.securityCenter.blockedIps.table.ip")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.securityCenter.blockedIps.table.status")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.securityCenter.blockedIps.table.source")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.securityCenter.blockedIps.table.reason")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.securityCenter.blockedIps.table.expires")}</th>
                                    <th scope="col" class="text-left hidden lg:table-cell">${localizer.localize("admin.securityCenter.blockedIps.table.createdBy")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(SecurityIpBlock block : blockPage.items())
                                    !{boolean active = block.isActive(nowInstant);}
                                    !{boolean allowlisted = allowlistedIps.contains(block.ipAddress());}
                                    <tr>
                                        <td class="text-left whitespace-nowrap">
                                            <div class="flex items-center gap-2">
                                                <span class="font-mono text-xs font-medium text-foreground">${block.ipAddress()}</span>
                                                @if(allowlisted)
                                                    @template.tag.statusBadge(variant = "info", title = localizer.text("admin.securityCenter.blockedIps.allowlistedHint"), label = @`${localizer.localize("admin.securityCenter.blockedIps.badge.allowlisted")}`)
                                                @endif
                                            </div>
                                        </td>
                                        <td class="text-left whitespace-nowrap">
                                            @if(active)
                                                @template.tag.statusBadge(variant = "danger", label = @`${localizer.localize("admin.securityCenter.blockedIps.status.active")}`)
                                            @else
                                                @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.securityCenter.blockedIps.status.expired")}`)
                                            @endif
                                        </td>
                                        <td class="text-left whitespace-nowrap">
                                            <span class="badge font-mono" data-variant="${block.source() == IpBlockSource.MANUAL ? "secondary" : "outline"}">
                                                ${block.source().name()}
                                            </span>
                                        </td>
                                        <td class="text-left text-sm text-muted-foreground max-w-[18rem] truncate" title="${block.reason() != null ? block.reason() : ""}">
                                            ${block.reason() != null && !block.reason().isBlank() ? block.reason() : "—"}
                                        </td>
                                        <td class="text-right text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                                            ${block.expiresAt() != null ? AdminLayoutModel.formatTimestamp(block.expiresAt()) : localizer.text("admin.securityCenter.blockedIps.permanent")}
                                        </td>
                                        <td class="text-left text-xs text-muted-foreground whitespace-nowrap hidden lg:table-cell">
                                            ${block.createdBy() != null && !block.createdBy().isBlank() ? block.createdBy() : "system"}
                                        </td>
                                        <td class="text-right whitespace-nowrap">
                                            <form method="post" action="${pageUrl}/${block.id().toString()}/delete" class="inline-block">
                                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                <input type="hidden" name="q" value="${searchQuery}">
                                                <input type="hidden" name="source" value="${selectedSource}">
                                                <input type="hidden" name="activeOnly" value="${activeOnly}">
                                                <input type="hidden" name="page" value="${blockPage.page()}">
                                                <input type="hidden" name="size" value="${blockPage.pageSize()}">
                                                <button type="button"
                                                        class="btn text-muted-foreground hover:text-destructive"
                                                        data-variant="ghost"
                                                        data-size="xs"
                                                        data-confirm-submit="true"
                                                        data-confirm-title="${localizer.text("admin.securityCenter.blockedIps.unblock.title")}"
                                                        data-confirm-message="${localizer.text("admin.securityCenter.blockedIps.unblock.message", block.ipAddress())}"
                                                        data-confirm-action="${localizer.text("admin.securityCenter.blockedIps.action.unblock")}">
                                                    ${localizer.localize("admin.securityCenter.blockedIps.action.unblock")}
                                                </button>
                                            </form>
                                        </td>
                                    </tr>
                                @endfor
                            </tbody>
                        </table>
                    </div>

                    @if(blockPage.totalPages() > 1)
                        <div class="border-t border-border px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                            <p class="text-xs text-muted-foreground tabular-nums">
                                ${localizer.localize("admin.audit.pagination.summary", blockPage.page() + 1, Math.max(blockPage.totalPages(), 1), blockPage.totalItems())}
                            </p>
                            <div class="flex items-center gap-2">
                                @if(blockPage.hasPrevious())
                                    <a href="${pageUrl}?page=${blockPage.page() - 1}&size=${blockPage.pageSize()}${filterParams}" class="btn" data-variant="outline">
                                        ${localizer.localize("admin.audit.pagination.previous")}
                                    </a>
                                @else
                                    <button type="button" class="btn" data-variant="outline" disabled>${localizer.localize("admin.audit.pagination.previous")}</button>
                                @endif
                                @if(blockPage.hasNext())
                                    <a href="${pageUrl}?page=${blockPage.page() + 1}&size=${blockPage.pageSize()}${filterParams}" class="btn" data-variant="outline">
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

            <%-- Block IP Modal --%>
            <dialog id="block-ip-dialog"
                    class="dialog"
                    aria-labelledby="block-ip-dialog-title"
                    aria-describedby="block-ip-dialog-description"
                    data-auto-open-dialog="${openBlockModal ? "true" : null}"
                    data-reset-on-close="true">
                <div class="sm:max-w-md">
                    <header>
                        <h2 id="block-ip-dialog-title">${localizer.localize("admin.securityCenter.blockedIps.modal.title")}</h2>
                        <p id="block-ip-dialog-description">${localizer.localize("admin.securityCenter.blockedIps.modal.description")}</p>
                    </header>
                    <section>
                        <form id="block-ip-form" method="post" action="${pageUrl}" class="space-y-4">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <input type="hidden" name="q" value="${searchQuery}">
                            <input type="hidden" name="source" value="${selectedSource}">
                            <input type="hidden" name="activeOnly" value="${activeOnly}">
                            <input type="hidden" name="size" value="${blockPage.pageSize()}">

                            @if(formError != null && !formError.isBlank())
                                <div role="alert" class="alert" data-variant="destructive" data-dialog-error="true">
                                    @template.tag.icon(name = "alert-circle")
                                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                                    <section>${formError}</section>
                                </div>
                            @endif

                            <div class="field gap-2">
                                <label for="block-ip-address" class="label">
                                    ${localizer.localize("admin.securityCenter.blockedIps.field.ip")}
                                </label>
                                <input id="block-ip-address"
                                       name="ipAddress"
                                       type="text"
                                       required
                                       value="${formIpAddress}"
                                       placeholder="203.0.113.42"
                                       class="input w-full font-mono text-sm">
                                <p class="text-xs text-muted-foreground">${localizer.localize("admin.securityCenter.blockedIps.field.ipHelp")}</p>
                            </div>

                            <div class="field gap-2">
                                <label for="block-ip-duration" class="label">
                                    ${localizer.localize("admin.securityCenter.blockedIps.field.duration")}
                                </label>
                                <select id="block-ip-duration" name="duration" class="select w-full" data-default-value="24h">
                                    <option value="1h" selected="${"1h".equals(formDuration)}">${localizer.localize("admin.securityCenter.blockedIps.duration.1h")}</option>
                                    <option value="24h" selected="${"24h".equals(formDuration)}">${localizer.localize("admin.securityCenter.blockedIps.duration.24h")}</option>
                                    <option value="7d" selected="${"7d".equals(formDuration)}">${localizer.localize("admin.securityCenter.blockedIps.duration.7d")}</option>
                                    <option value="30d" selected="${"30d".equals(formDuration)}">${localizer.localize("admin.securityCenter.blockedIps.duration.30d")}</option>
                                    <option value="permanent" selected="${"permanent".equals(formDuration)}">${localizer.localize("admin.securityCenter.blockedIps.duration.permanent")}</option>
                                </select>
                            </div>

                            <div class="field gap-2">
                                <label for="block-ip-reason" class="label">
                                    ${localizer.localize("admin.securityCenter.blockedIps.field.reason")}
                                </label>
                                <textarea id="block-ip-reason"
                                          name="reason"
                                          rows="3"
                                          maxlength="500"
                                          placeholder="${localizer.text("admin.securityCenter.blockedIps.field.reasonPlaceholder")}"
                                          class="textarea w-full text-sm">${formReason}</textarea>
                            </div>
                        </form>
                    </section>
                    <footer>
                        <button type="button" class="btn" data-variant="outline" data-dialog-close>
                            ${localizer.localize("common.cancel")}
                        </button>
                        <button type="submit" form="block-ip-form" class="btn" data-variant="destructive">
                            ${localizer.localize("admin.securityCenter.blockedIps.action.confirmBlock")}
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
        </div>
    `
)
