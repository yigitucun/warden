@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.admin.web.AdminSessionView
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<AdminSessionView> sessions
@param String statusMessage = null

<div id="sessions-section" class="space-y-4">
    @if(statusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${statusMessage}</section>
        </div>
    @endif

    @if(sessions.isEmpty())
        @template.components.empty_state(
            iconName = "monitor",
            title = localizer.text("admin.sessions.empty.title"),
            description = localizer.text("admin.sessions.empty.description")
        )
    @else
        <div class="rounded-xl border bg-card overflow-hidden">
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.sessions.table.user")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.sessions.table.ip")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.sessions.table.userAgent")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.sessions.table.createdAt")}</th>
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
                                <td class="text-left align-middle text-xs text-muted-foreground max-w-xs truncate"
                                    title="${session.userAgent() != null ? session.userAgent() : ""}">
                                    ${session.userAgent() != null ? session.userAgent() : "—"}
                                </td>
                                <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap">
                                    ${AdminLayoutModel.formatTimestamp(session.createdAt())}
                                </td>
                                <td class="text-right align-middle whitespace-nowrap">
                                    <form method="post"
                                          action="/admin/realms/${realm.name()}/sessions/${session.id().toString()}/revoke"
                                          hx-delete="/admin/realms/${realm.name()}/sessions/${session.id().toString()}"
                                          hx-target="#sessions-section"
                                          hx-swap="outerHTML"
                                          hx-disinherit="hx-target hx-swap"
                                          hx-confirm="${localizer.text("admin.sessions.action.revokeConfirm", session.username())}"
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
        </div>
    @endif
</div>
