@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Group group
@param List<User> members = List.of()
@param List<User> availableUsers = List.of()
@param String membersErrorMessage = null
@param String membersStatusMessage = null

<section id="group-members-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.groups.detail.members.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.members.description")}</p>
    </div>

    @if(membersErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${membersErrorMessage}</section>
        </div>
    @endif

    @if(membersStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${membersStatusMessage}</section>
        </div>
    @endif

    @if(members.isEmpty())
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.members.empty")}</p>
    @else
        <div class="divide-y rounded-lg border">
            @for(User member : members)
                <div class="flex items-center justify-between gap-4 px-4 py-2.5">
                    <div class="flex flex-col gap-0.5 min-w-0">
                        <a href="/admin/realms/${realm.name()}/users/${member.id().toString()}"
                           class="font-mono text-xs font-medium text-foreground hover:underline truncate">
                            ${member.username()}
                        </a>
                        @if(member.email() != null && !member.email().isBlank())
                            <span class="text-xs text-muted-foreground truncate">${member.email()}</span>
                        @endif
                    </div>
                    <form method="post"
                          action="/admin/realms/${realm.name()}/groups/${group.id().toString()}/members/${member.id().toString()}/delete"
                          hx-delete="/admin/realms/${realm.name()}/groups/${group.id().toString()}/members/${member.id().toString()}"
                          hx-target="#group-members-section"
                          hx-swap="outerHTML"
                          hx-disinherit="hx-target hx-swap"
                          class="shrink-0">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <button type="submit" class="btn" data-variant="ghost">
                            ${localizer.localize("admin.groups.detail.members.removeAction")}
                        </button>
                    </form>
                </div>
            @endfor
        </div>
    @endif

    @if(!availableUsers.isEmpty())
        <form method="post"
              action="/admin/realms/${realm.name()}/groups/${group.id().toString()}/members"
              hx-post="/admin/realms/${realm.name()}/groups/${group.id().toString()}/members"
              hx-target="#group-members-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center pt-1">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <select name="userId" class="select w-full sm:max-w-xs" required aria-label="${localizer.text("admin.groups.detail.members.selectPlaceholder")}">
                @for(User candidate : availableUsers)
                    <option value="${candidate.id().toString()}">
                        ${candidate.username()}${candidate.email() != null ? " (" + candidate.email() + ")" : ""}
                    </option>
                @endfor
            </select>
            <button type="submit" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                @template.tag.icon(name = "plus", dataIcon = "inline-start")
                <span>${localizer.localize("admin.groups.detail.members.addAction")}</span>
            </button>
        </form>
    @elseif(!members.isEmpty())
        <p class="text-xs text-muted-foreground">${localizer.localize("admin.groups.detail.members.allAdded")}</p>
    @endif
</section>
