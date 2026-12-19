@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.session.domain.UserSession
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param List<UserSession> activeSessions = List.of()
@param String sessionsStatusMessage = null

<section id="user-sessions-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.sessions.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.sessions.description")}</p>
        </div>

        <form method="post"
              action="/admin/realms/${realm.name()}/users/${user.id().toString()}/sessions/revoke-all"
              hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/sessions/revoke-all"
              hx-target="#user-sessions-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              hx-confirm="${localizer.text("admin.users.detail.sessions.revokeAllConfirm", user.username())}"
              class="shrink-0">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <button type="submit" class="btn" data-variant="outline">
                @template.tag.icon(name = "log-out", dataIcon = "inline-start")
                <span>${localizer.localize("admin.users.detail.sessions.revokeAllAction")}</span>
            </button>
        </form>
    </div>

    @if(sessionsStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${sessionsStatusMessage}</section>
        </div>
    @endif

    @if(activeSessions.isEmpty())
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.sessions.empty")}</p>
    @else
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
                            <td class="text-left align-middle font-mono text-xs text-foreground whitespace-nowrap">
                                ${session.ipAddress() != null ? session.ipAddress() : "—"}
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
                                      action="/admin/realms/${realm.name()}/users/${user.id().toString()}/sessions/${session.id().toString()}/revoke"
                                      hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/sessions/${session.id().toString()}/revoke"
                                      hx-target="#user-sessions-section"
                                      hx-swap="outerHTML"
                                      hx-disinherit="hx-target hx-swap"
                                      hx-confirm="${localizer.text("admin.sessions.action.revokeConfirm", user.username())}"
                                      class="inline">
                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                    <button type="submit" class="btn" data-variant="outline" data-size="xs">
                                        ${localizer.localize("admin.sessions.action.revoke")}
                                    </button>
                                </form>
                            </td>
                        </tr>
                    @endfor
                </tbody>
            </table>
        </div>
    @endif
</section>
