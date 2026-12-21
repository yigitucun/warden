@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param List<Group> assignedGroups = List.of()
@param List<Group> availableGroups = List.of()
@param String groupsErrorMessage = null
@param String groupsStatusMessage = null

<section id="user-groups-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.groups.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.groups.description")}</p>
    </div>

    @if(groupsErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${groupsErrorMessage}</section>
        </div>
    @endif

    @if(groupsStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${groupsStatusMessage}</section>
        </div>
    @endif

    @if(assignedGroups.isEmpty())
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.groups.empty")}</p>
    @else
        <div class="divide-y rounded-lg border">
            @for(Group group : assignedGroups)
                <div class="flex items-center justify-between gap-4 px-4 py-2.5">
                    <div class="flex flex-col gap-0.5 min-w-0">
                        <a href="/admin/realms/${realm.name()}/groups/${group.id().toString()}"
                           class="font-mono text-xs font-medium text-foreground hover:underline truncate">
                            ${group.name()}
                        </a>
                        @if(group.description() != null)
                            <span class="text-xs text-muted-foreground truncate">${group.description()}</span>
                        @endif
                    </div>
                    <form method="post"
                          action="/admin/realms/${realm.name()}/users/${user.id().toString()}/groups/${group.id().toString()}/delete"
                          hx-delete="/admin/realms/${realm.name()}/users/${user.id().toString()}/groups/${group.id().toString()}"
                          hx-target="#user-groups-section"
                          hx-swap="outerHTML"
                          hx-disinherit="hx-target hx-swap"
                          class="shrink-0">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <button type="submit" class="btn" data-variant="ghost">
                            ${localizer.localize("admin.users.detail.groups.removeAction")}
                        </button>
                    </form>
                </div>
            @endfor
        </div>
    @endif

    @if(!availableGroups.isEmpty())
        <form method="post"
              action="/admin/realms/${realm.name()}/users/${user.id().toString()}/groups"
              hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/groups"
              hx-target="#user-groups-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center pt-1">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <select name="groupId" class="select w-full sm:max-w-xs" required aria-label="${localizer.text("admin.users.detail.groups.selectPlaceholder")}">
                @for(Group group : availableGroups)
                    <option value="${group.id().toString()}">${group.name()}</option>
                @endfor
            </select>
            <button type="submit" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                @template.tag.icon(name = "plus", dataIcon = "inline-start")
                <span>${localizer.localize("admin.users.detail.groups.addAction")}</span>
            </button>
        </form>
    @elseif(!assignedGroups.isEmpty())
        <p class="text-xs text-muted-foreground">${localizer.localize("admin.users.detail.groups.allAssigned")}</p>
    @endif
</section>
