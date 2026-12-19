@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Role role

!{boolean isProtected = realm.isMaster() && Role.ADMIN_ROLE_NAME.equals(role.name());}

<tr id="role-row-${role.id().toString()}">
    <td class="text-left">
        <div class="flex items-center gap-2">
            <span class="font-mono text-xs font-medium text-foreground">${role.name()}</span>
            @if(isProtected)
                <span class="badge" data-variant="secondary">
                    @template.tag.icon(name = "lock", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.roles.badge.system")}</span>
                </span>
            @endif
        </div>
    </td>
    <td class="text-left text-sm text-muted-foreground">
        ${role.description() != null ? role.description() : "—"}
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap">
        ${AdminLayoutModel.formatTimestamp(role.createdAt())}
    </td>
    <td class="text-right whitespace-nowrap">
        <div class="inline-flex items-center justify-end gap-2">
            @if(isProtected)
                <button type="button"
                        class="btn"
                        data-variant="ghost"
                        disabled
                        title="${localizer.text("admin.roles.system.protected")}">
                    @template.tag.icon(name = "lock", dataIcon = "inline-start")
                    <span>${localizer.localize("common.delete")}</span>
                </button>
            @else
                <form method="post"
                      action="/admin/realms/${realm.name()}/roles/${role.id().toString()}/delete"
                      hx-delete="/admin/realms/${realm.name()}/roles/${role.id().toString()}"
                      hx-target="#roles-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      hx-confirm="${localizer.text("admin.roles.delete.confirm", role.name())}"
                      class="inline">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit" class="btn" data-variant="ghost">
                        @template.tag.icon(name = "trash", dataIcon = "inline-start")
                        <span>${localizer.localize("common.delete")}</span>
                    </button>
                </form>
            @endif
        </div>
    </td>
</tr>
