@import java.util.List
@import com.yigitucun.warden.admin.web.AdminAuditLogController
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.audit.application.AuditLogPage
@import com.yigitucun.warden.audit.domain.AuditAction
@import com.yigitucun.warden.audit.domain.AuditLog
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param AuditLogPage logPage
@param String selectedAction = ""
@param List<AuditAction> availableActions

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.audit.title"),
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.audit.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.audit.description", realm.name())}</p>
                </div>
            </div>

            <div class="space-y-4">
                <form method="get"
                      action="/admin/realms/${realm.name()}/audit-logs"
                      class="warden-table-toolbar">
                    <input type="hidden" name="size" value="${logPage.pageSize()}">
                    <label for="audit-action-filter" class="sr-only">${localizer.localize("admin.audit.filter.label")}</label>
                    <select id="audit-action-filter"
                            name="action"
                            class="select w-full sm:max-w-xs"
                            data-auto-submit="true">
                        <option value="" selected="${selectedAction.isEmpty()}">${localizer.localize("admin.audit.filter.all")}</option>
                        @for(AuditAction action : availableActions)
                            <option value="${action.name()}" selected="${action.name().equals(selectedAction)}">${action.name()}</option>
                        @endfor
                    </select>
                    <div class="flex items-center gap-2">
                        <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.audit.filter.apply")}</button>
                        @if(!selectedAction.isEmpty())
                            <a href="/admin/realms/${realm.name()}/audit-logs?size=${logPage.pageSize()}" class="btn" data-variant="ghost">
                                ${localizer.localize("admin.audit.filter.clear")}
                            </a>
                        @endif
                    </div>
                </form>

                @if(logPage.items().isEmpty())
                    @template.components.empty_state(
                        iconName = "activity",
                        title = localizer.text("admin.audit.empty.title"),
                        description = localizer.text("admin.audit.empty.description")
                    )
                @else
                    <div class="warden-table-card">
                        <div class="table-container" tabindex="0">
                            <table class="table">
                                <thead>
                                    <tr>
                                        <th scope="col" class="text-left">${localizer.localize("admin.audit.table.timestamp")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.audit.table.action")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.audit.table.actor")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.audit.table.target")}</th>
                                        <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.audit.table.ip")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @for(AuditLog entry : logPage.items())
                                        <tr>
                                            <td class="text-left text-sm text-muted-foreground tabular-nums whitespace-nowrap">
                                                ${AdminLayoutModel.formatTimestamp(entry.createdAt())}
                                            </td>
                                            <td class="text-left whitespace-nowrap">
                                                <span class="badge font-mono" data-variant="${AdminAuditLogController.badgeVariant(entry.action())}">
                                                    ${entry.action()}
                                                </span>
                                            </td>
                                            <td class="text-left text-sm text-foreground">
                                                ${entry.actorUsername() != null ? entry.actorUsername() : "—"}
                                            </td>
                                            <td class="text-left">
                                                <div class="flex flex-col gap-0.5 min-w-0">
                                                    @if(entry.targetId() != null)
                                                        <span class="font-mono text-xs text-foreground max-w-[18rem] truncate">
                                                            @if(entry.targetType() != null)${entry.targetType()}: @endif${entry.targetId()}
                                                        </span>
                                                    @else
                                                        <span class="text-sm text-muted-foreground">—</span>
                                                    @endif
                                                    @if(entry.details() != null)
                                                        <span class="text-xs text-muted-foreground max-w-[20rem] truncate">${entry.details()}</span>
                                                    @endif
                                                </div>
                                            </td>
                                            <td class="text-right font-mono text-xs text-muted-foreground whitespace-nowrap hidden lg:table-cell">
                                                ${entry.ipAddress() != null ? entry.ipAddress() : "—"}
                                            </td>
                                        </tr>
                                    @endfor
                                </tbody>
                            </table>
                        </div>

                        <div class="warden-table-footer">
                            <p class="text-xs text-muted-foreground tabular-nums">
                                ${localizer.localize("admin.audit.pagination.summary", logPage.page() + 1, Math.max(logPage.totalPages(), 1), logPage.totalItems())}
                            </p>
                            <div class="flex items-center gap-2">
                                @if(logPage.hasPrevious())
                                    <a href="/admin/realms/${realm.name()}/audit-logs?page=${logPage.page() - 1}&size=${logPage.pageSize()}${selectedAction.isEmpty() ? "" : "&action=" + selectedAction}"
                                       class="btn"
                                       data-variant="outline">
                                        ${localizer.localize("admin.audit.pagination.previous")}
                                    </a>
                                @else
                                    <button type="button" class="btn" data-variant="outline" disabled>
                                        ${localizer.localize("admin.audit.pagination.previous")}
                                    </button>
                                @endif
                                @if(logPage.hasNext())
                                    <a href="/admin/realms/${realm.name()}/audit-logs?page=${logPage.page() + 1}&size=${logPage.pageSize()}${selectedAction.isEmpty() ? "" : "&action=" + selectedAction}"
                                       class="btn"
                                       data-variant="outline">
                                        ${localizer.localize("admin.audit.pagination.next")}
                                    </a>
                                @else
                                    <button type="button" class="btn" data-variant="outline" disabled>
                                        ${localizer.localize("admin.audit.pagination.next")}
                                    </button>
                                @endif
                            </div>
                        </div>
                    </div>
                @endif
            </div>
        </div>
    `
)
