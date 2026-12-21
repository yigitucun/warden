@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Group group
@param List<Role> assignedRoles = List.of()
@param List<Role> availableRoles = List.of()
@param String rolesErrorMessage = null
@param String rolesStatusMessage = null

<section id="group-roles-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.groups.detail.roles.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.roles.description")}</p>
    </div>

    @if(rolesErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${rolesErrorMessage}</section>
        </div>
    @endif

    @if(rolesStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${rolesStatusMessage}</section>
        </div>
    @endif

    @if(assignedRoles.isEmpty())
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.roles.empty")}</p>
    @else
        <div class="divide-y rounded-lg border">
            @for(Role role : assignedRoles)
                <div class="flex items-center justify-between gap-4 px-4 py-2.5">
                    <div class="flex flex-col gap-0.5 min-w-0">
                        <span class="font-mono text-xs font-medium text-foreground">${role.name()}</span>
                        @if(role.description() != null)
                            <span class="text-xs text-muted-foreground truncate">${role.description()}</span>
                        @endif
                    </div>
                    <form method="post"
                          action="/admin/realms/${realm.name()}/groups/${group.id().toString()}/roles/${role.id().toString()}/delete"
                          hx-delete="/admin/realms/${realm.name()}/groups/${group.id().toString()}/roles/${role.id().toString()}"
                          hx-target="#group-roles-section"
                          hx-swap="outerHTML"
                          hx-disinherit="hx-target hx-swap"
                          class="shrink-0">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <button type="submit" class="btn" data-variant="ghost">
                            ${localizer.localize("admin.groups.detail.roles.removeAction")}
                        </button>
                    </form>
                </div>
            @endfor
        </div>
    @endif

    @if(!availableRoles.isEmpty())
        <form method="post"
              action="/admin/realms/${realm.name()}/groups/${group.id().toString()}/roles"
              hx-post="/admin/realms/${realm.name()}/groups/${group.id().toString()}/roles"
              hx-target="#group-roles-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center pt-1">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <select name="roleId" class="select w-full sm:max-w-xs" required aria-label="${localizer.text("admin.groups.detail.roles.selectPlaceholder")}">
                @for(Role role : availableRoles)
                    <option value="${role.id().toString()}">${role.name()}</option>
                @endfor
            </select>
            <button type="submit" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                @template.tag.icon(name = "plus", dataIcon = "inline-start")
                <span>${localizer.localize("admin.groups.detail.roles.assignAction")}</span>
            </button>
        </form>
    @elseif(!assignedRoles.isEmpty())
        <p class="text-xs text-muted-foreground">${localizer.localize("admin.groups.detail.roles.allAssigned")}</p>
    @endif
</section>
