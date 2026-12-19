@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.session.domain.UserSession
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String csrfParameterName
@param String csrfToken
@param List<UserSession> activeSessions = List.of()
@param String currentSessionId = ""
@param String sessionsStatusMessage = null

<div id="account-sessions-section" class="space-y-4">
    @if(sessionsStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${sessionsStatusMessage}</section>
        </div>
    @endif

    @if(activeSessions.size() > 1)
        <div class="flex justify-end">
            <form method="post"
                  action="/realms/${realmName}/account/sessions/revoke-others"
                  hx-post="/realms/${realmName}/account/sessions/revoke-others"
                  hx-target="#account-sessions-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  hx-confirm="${localizer.text("account.sessions.action.revokeOthersConfirm")}">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <button type="submit" class="btn" data-variant="outline">
                    @template.tag.icon(name = "log-out", dataIcon = "inline-start")
                    <span>${localizer.localize("account.sessions.action.revokeOthers")}</span>
                </button>
            </form>
        </div>
    @endif

    @if(activeSessions.isEmpty())
        @template.components.empty_state(
            iconName = "monitor",
            title = localizer.text("account.sessions.empty.title"),
            description = localizer.text("account.sessions.empty.description")
        )
    @else
        <div class="rounded-xl border bg-card overflow-hidden">
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.sessions.table.ip")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.sessions.table.userAgent")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.sessions.table.createdAt")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.sessions.table.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(UserSession session : activeSessions)
                            <tr>
                                <td class="text-left align-middle whitespace-nowrap">
                                    <div class="flex items-center gap-2">
                                        <span class="font-mono text-xs text-foreground">${session.ipAddress() != null ? session.ipAddress() : "—"}</span>
                                        @if(currentSessionId.equals(session.sessionId()))
                                            <span class="badge" data-variant="secondary">${localizer.localize("account.sessions.badge.current")}</span>
                                        @endif
                                    </div>
                                </td>
                                <td class="text-left align-middle text-xs text-muted-foreground max-w-xs truncate"
                                    title="${session.userAgent() != null ? session.userAgent() : ""}">
                                    ${session.userAgent() != null ? session.userAgent() : "—"}
                                </td>
                                <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap">
                                    ${AdminLayoutModel.formatTimestamp(session.createdAt())}
                                </td>
                                <td class="text-right align-middle whitespace-nowrap">
                                    <form method="post"
                                          action="/realms/${realmName}/account/sessions/${session.id().toString()}/revoke"
                                          hx-post="/realms/${realmName}/account/sessions/${session.id().toString()}/revoke"
                                          hx-target="#account-sessions-section"
                                          hx-swap="outerHTML"
                                          hx-disinherit="hx-target hx-swap"
                                          hx-confirm="${localizer.text("account.sessions.action.revokeConfirm")}"
                                          class="inline">
                                        <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                                        <button type="submit" class="btn" data-variant="outline" data-size="xs">
                                            ${localizer.localize("account.sessions.action.revoke")}
                                        </button>
                                    </form>
                                </td>
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>
        </div>
    @endif
</div>
