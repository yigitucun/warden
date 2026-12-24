@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.admin.web.AdminSessionView
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.session.application.UserSessionPage
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param UserSessionPage sessionPage
@param List<AdminSessionView> sessions
@param String searchQuery = ""
@param String statusMessage = null

<div id="sessions-section" class="space-y-4">
    <div class="rounded-xl border bg-card overflow-hidden">
        <form method="get"
              action="/admin/realms/${realm.name()}/sessions"
              hx-indicator="#sessions-search-spinner, #sessions-list-content"
              class="border-b px-4 py-3 flex flex-col gap-2 sm:flex-row sm:items-center">
            <input type="hidden" name="size" value="${sessionPage.pageSize()}">
            <label for="sessions-search" class="sr-only">${localizer.localize("admin.sessions.filter.placeholder")}</label>
            <div class="input-group input w-full sm:max-w-sm gap-1.5">
                <input id="sessions-search"
                       type="search"
                       name="q"
                       value="${searchQuery}"
                       placeholder="${localizer.text("admin.sessions.filter.placeholder")}">
                <span id="sessions-search-spinner"
                      data-align="inline-end"
                      class="warden-search-spinner text-muted-foreground"
                      aria-hidden="true">
                    @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                </span>
            </div>
            <div class="flex items-center gap-2">
                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.sessions.filter.apply")}</button>
                @if(!searchQuery.isEmpty())
                    <a href="/admin/realms/${realm.name()}/sessions?size=${sessionPage.pageSize()}" class="btn" data-variant="ghost">
                        ${localizer.localize("admin.sessions.filter.clear")}
                    </a>
                @endif
            </div>
        </form>

        <div id="sessions-list-content" class="warden-search-target">
        @if(sessions.isEmpty())
            <div class="p-6">
                @template.components.empty_state(
                    iconName = "monitor",
                    title = localizer.text("admin.sessions.empty.title"),
                    description = localizer.text("admin.sessions.empty.description"),
                    bordered = false
                )
            </div>
        @else
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.sessions.table.user")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.sessions.table.ip")}</th>
                            <th scope="col" class="text-left hidden lg:table-cell">${localizer.localize("admin.sessions.table.userAgent")}</th>
                            <th scope="col" class="text-right hidden md:table-cell">${localizer.localize("admin.sessions.table.createdAt")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.sessions.table.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(AdminSessionView session : sessions)
                            <tr>
                                <td class="text-left align-middle">
                                    <a href="/admin/realms/${realm.name()}/users/${session.userId().toString()}"
                                       class="font-medium text-foreground hover:underline">
                                        ${session.username()}
                                    </a>
                                </td>
                                <td class="text-left align-middle font-mono text-xs text-muted-foreground whitespace-nowrap">
                                    ${session.ipAddress() != null ? session.ipAddress() : "—"}
                                </td>
                                <td class="text-left align-middle text-xs text-muted-foreground max-w-xs truncate hidden lg:table-cell"
                                    title="${session.userAgent() != null ? session.userAgent() : ""}">
                                    ${session.userAgent() != null ? session.userAgent() : "—"}
                                </td>
                                <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden md:table-cell">
                                    ${AdminLayoutModel.formatTimestamp(session.createdAt())}
                                </td>
                                <td class="text-right align-middle whitespace-nowrap">
                                    !{String sessionId = session.id().toString();}
                                    <div id="session-actions-${sessionId}" class="dropdown-menu">
                                        <button type="button"
                                                id="session-actions-${sessionId}-trigger"
                                                class="btn"
                                                data-variant="ghost"
                                                data-size="icon-sm"
                                                aria-haspopup="menu"
                                                aria-controls="session-actions-${sessionId}-menu"
                                                aria-expanded="false"
                                                aria-label="${localizer.text("common.actions")}">
                                            @template.tag.icon(name = "more-horizontal")
                                        </button>
                                        <div id="session-actions-${sessionId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[11rem]">
                                            <div role="menu" id="session-actions-${sessionId}-menu" aria-labelledby="session-actions-${sessionId}-trigger">
                                                <a href="/admin/realms/${realm.name()}/users/${session.userId().toString()}" role="menuitem">
                                                    <span>${localizer.localize("common.viewDetails")}</span>
                                                </a>
                                                <hr role="separator" />
                                                <form method="post"
                                                      action="/admin/realms/${realm.name()}/sessions/${sessionId}/revoke"
                                                      hx-delete="/admin/realms/${realm.name()}/sessions/${sessionId}"
                                                      hx-target="#sessions-section"
                                                      hx-swap="outerHTML"
                                                      hx-disinherit="hx-target hx-swap"
                                                      hx-confirm="${localizer.text("admin.sessions.action.revokeConfirm", session.username())}"
                                                      class="w-full">
                                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                    <button type="submit" role="menuitem" class="w-full text-left text-destructive">
                                                        <span>${localizer.localize("admin.sessions.action.revoke")}</span>
                                                    </button>
                                                </form>
                                            </div>
                                        </div>
                                    </div>
                                </td>
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>

            <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <p class="text-xs text-muted-foreground tabular-nums">
                    ${localizer.localize("admin.sessions.pagination.summary", sessionPage.page() + 1, Math.max(sessionPage.totalPages(), 1), sessionPage.totalItems())}
                </p>
                <div class="flex items-center gap-2">
                    @if(sessionPage.hasPrevious())
                        <a href="/admin/realms/${realm.name()}/sessions?page=${sessionPage.page() - 1}&size=${sessionPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                           class="btn"
                           data-variant="outline">
                            ${localizer.localize("admin.sessions.pagination.previous")}
                        </a>
                    @else
                        <button type="button" class="btn" data-variant="outline" disabled>
                            ${localizer.localize("admin.sessions.pagination.previous")}
                        </button>
                    @endif
                    @if(sessionPage.hasNext())
                        <a href="/admin/realms/${realm.name()}/sessions?page=${sessionPage.page() + 1}&size=${sessionPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                           class="btn"
                           data-variant="outline">
                            ${localizer.localize("admin.sessions.pagination.next")}
                        </a>
                    @else
                        <button type="button" class="btn" data-variant="outline" disabled>
                            ${localizer.localize("admin.sessions.pagination.next")}
                        </button>
                    @endif
                </div>
            </div>
        @endif
        </div>
    </div>
</div>
