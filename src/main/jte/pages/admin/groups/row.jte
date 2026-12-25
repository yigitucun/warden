@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.application.GroupSummary
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param GroupSummary group

!{String groupId = group.id().toString();}
!{String baseUrl = "/admin/realms/" + realm.name() + "/groups/" + groupId;}

<tr id="group-row-${groupId}">
    <td class="text-left align-middle">
        <a href="${baseUrl}" class="font-mono text-xs font-medium text-foreground hover:underline">
            ${group.name()}
        </a>
    </td>
    <td class="text-left align-middle text-sm text-muted-foreground max-w-[18rem] truncate hidden md:table-cell"
        title="${group.description() != null ? group.description() : ""}">
        ${group.description() != null ? group.description() : "—"}
    </td>
    <td class="text-right align-middle text-sm text-foreground tabular-nums whitespace-nowrap">
        ${group.memberCount()}
    </td>
    <td class="text-right align-middle text-sm text-foreground tabular-nums whitespace-nowrap">
        ${group.roleCount()}
    </td>
    <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">
        ${AdminLayoutModel.formatTimestamp(group.createdAt())}
    </td>
    <td class="text-right align-middle whitespace-nowrap">
        <div id="group-actions-${groupId}" class="dropdown-menu">
            <button type="button"
                    id="group-actions-${groupId}-trigger"
                    class="btn"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-haspopup="menu"
                    aria-controls="group-actions-${groupId}-menu"
                    aria-expanded="false"
                    aria-label="${localizer.text("common.actions")}">
                @template.tag.icon(name = "more-horizontal")
            </button>
            <div id="group-actions-${groupId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[10rem]">
                <div role="menu" id="group-actions-${groupId}-menu" aria-labelledby="group-actions-${groupId}-trigger">
                    <a href="${baseUrl}" role="menuitem">
                        <span>${localizer.localize("admin.groups.action.manage")}</span>
                    </a>
                    <hr role="separator" />
                    <form method="post"
                          action="${baseUrl}/delete?view=list"
                          hx-delete="${baseUrl}?view=list"
                          hx-target="#groups-section"
                          hx-swap="outerHTML"
                          hx-disinherit="hx-target hx-swap"
                          hx-confirm="${localizer.text("admin.groups.delete.confirm", group.name())}"
                          class="w-full">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                            <span>${localizer.localize("common.delete")}</span>
                        </button>
                    </form>
                </div>
            </div>
        </div>
    </td>
</tr>
