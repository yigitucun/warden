@import java.util.List
@import java.util.Map
@import java.util.UUID
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.application.InheritedUserRole
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param List<Role> assignedRoles = List.of()
@param List<InheritedUserRole> inheritedOnlyRoles = List.of()
@param Map<UUID, List<String>> inheritedSourcesByRoleId = Map.of()
@param List<Role> availableRoles = List.of()
@param String rolesErrorMessage = null
@param String rolesStatusMessage = null

<section id="user-roles-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.roles.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.roles.description")}</p>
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

    @if(assignedRoles.isEmpty() && inheritedOnlyRoles.isEmpty())
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.roles.empty")}</p>
    @else
        <div class="divide-y rounded-lg border">
            @for(Role role : assignedRoles)
                !{List<String> alsoInheritedFrom = inheritedSourcesByRoleId.getOrDefault(role.id(), List.of());}
                <div class="flex items-center justify-between gap-4 px-4 py-2.5">
                    <div class="flex flex-col gap-1 min-w-0">
                        <div class="flex flex-wrap items-center gap-1.5">
                            <span class="font-mono text-xs font-medium text-foreground">${role.name()}</span>
                            <span class="badge" data-variant="outline">${localizer.localize("admin.users.detail.roles.badge.direct")}</span>
                            @for(String sourceGroup : alsoInheritedFrom)
                                <span class="badge" data-variant="secondary">${localizer.localize("admin.users.detail.roles.badge.inheritedFrom", sourceGroup)}</span>
                            @endfor
                        </div>
                        @if(role.description() != null)
                            <span class="text-xs text-muted-foreground truncate">${role.description()}</span>
                        @endif
                    </div>
                    <form method="post"
                          action="/admin/realms/${realm.name()}/users/${user.id().toString()}/roles/${role.id().toString()}/delete"
                          hx-delete="/admin/realms/${realm.name()}/users/${user.id().toString()}/roles/${role.id().toString()}"
                          hx-target="#user-roles-section"
                          hx-swap="outerHTML"
                          hx-disinherit="hx-target hx-swap"
                          class="shrink-0">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <button type="submit" class="btn" data-variant="ghost">
                            ${localizer.localize("admin.users.detail.roles.removeAction")}
                        </button>
                    </form>
                </div>
            @endfor
            @for(InheritedUserRole inherited : inheritedOnlyRoles)
                <div class="flex items-center justify-between gap-4 px-4 py-2.5">
                    <div class="flex flex-col gap-1 min-w-0">
                        <div class="flex flex-wrap items-center gap-1.5">
                            <span class="font-mono text-xs font-medium text-foreground">${inherited.role().name()}</span>
                            @for(String sourceGroup : inherited.sourceGroupNames())
                                <span class="badge" data-variant="secondary">${localizer.localize("admin.users.detail.roles.badge.inheritedFrom", sourceGroup)}</span>
                            @endfor
                        </div>
                        @if(inherited.role().description() != null)
                            <span class="text-xs text-muted-foreground truncate">${inherited.role().description()}</span>
                        @endif
                    </div>
                    <span class="text-xs text-muted-foreground shrink-0">${localizer.localize("admin.users.detail.roles.inheritedReadOnly")}</span>
                </div>
            @endfor
        </div>
    @endif

    @if(!availableRoles.isEmpty())
        <form method="post"
              action="/admin/realms/${realm.name()}/users/${user.id().toString()}/roles"
              hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/roles"
              hx-target="#user-roles-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center pt-1">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <select name="roleId" class="select w-full sm:max-w-xs" required aria-label="${localizer.text("admin.users.detail.roles.selectPlaceholder")}">
                @for(Role role : availableRoles)
                    <option value="${role.id().toString()}">${role.name()}</option>
                @endfor
            </select>
            <button type="submit" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                @template.tag.icon(name = "plus", dataIcon = "inline-start")
                <span>${localizer.localize("admin.users.detail.roles.assignAction")}</span>
            </button>
        </form>
    @elseif(!assignedRoles.isEmpty())
        <p class="text-xs text-muted-foreground">${localizer.localize("admin.users.detail.roles.allAssigned")}</p>
    @endif
</section>
