@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Role role
@param String searchQuery = ""
@param int page = 0
@param int pageSize = 25

!{boolean isProtected = realm.isMaster() && Role.ADMIN_ROLE_NAME.equals(role.name());}
!{String roleId = role.id().toString();}
!{String baseUrl = "/admin/realms/" + realm.name() + "/roles/" + roleId;}

<tr id="role-row-${roleId}">
    <td class="text-left">
        <div class="flex items-center gap-2">
            <a href="${baseUrl}" class="font-mono text-xs font-medium text-foreground hover:underline">${role.name()}</a>
            @if(isProtected)
                <span class="badge" data-variant="secondary">
                    @template.tag.icon(name = "lock", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.roles.badge.system")}</span>
                </span>
            @endif
        </div>
    </td>
    <td class="text-left text-sm text-muted-foreground max-w-[20rem] truncate"
        title="${role.description() != null ? role.description() : ""}">
        ${role.description() != null ? role.description() : "—"}
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">
        ${AdminLayoutModel.formatTimestamp(role.createdAt())}
    </td>
    <td class="text-right whitespace-nowrap">
        <div id="role-actions-${roleId}" class="dropdown-menu">
            <button type="button"
                    id="role-actions-${roleId}-trigger"
                    class="btn"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-haspopup="menu"
                    aria-controls="role-actions-${roleId}-menu"
                    aria-expanded="false"
                    aria-label="${localizer.text("common.actions")}">
                @template.tag.icon(name = "more-horizontal")
            </button>
            <div id="role-actions-${roleId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[10rem]">
                <div role="menu" id="role-actions-${roleId}-menu" aria-labelledby="role-actions-${roleId}-trigger">
                    <a href="${baseUrl}" role="menuitem" class="w-full text-left">
                        <span>${localizer.localize("admin.roles.action.managePermissions")}</span>
                    </a>
                    @if(isProtected)
                        <button type="button" role="menuitem" disabled title="${localizer.text("admin.roles.system.protected")}">
                            <span>${localizer.localize("common.delete")}</span>
                        </button>
                    @else
                        <form method="post"
                              action="${baseUrl}/delete"
                              hx-delete="${baseUrl}"
                              hx-target="#roles-section"
                              hx-swap="outerHTML"
                              hx-disinherit="hx-target hx-swap"
                              hx-confirm="${localizer.text("admin.roles.delete.confirm", role.name())}"
                              class="w-full">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <input type="hidden" name="q" value="${searchQuery}">
                            <input type="hidden" name="page" value="${page}">
                            <input type="hidden" name="size" value="${pageSize}">
                            <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                                <span>${localizer.localize("common.delete")}</span>
                            </button>
                        </form>
                    @endif
                </div>
            </div>
        </div>
    </td>
</tr>
