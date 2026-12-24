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
@param List<Group> candidates = List.of()
@param String candidateQuery = ""
@param String groupSearchQuery = ""
@param int groupPage = 0
@param int groupSize = 25
@param int candidateLimit = 20

!{String userBaseUrl = "/admin/realms/" + realm.name() + "/users/" + user.id().toString();}

@if(candidates.isEmpty())
    <p class="text-xs text-muted-foreground">
        ${localizer.localize("admin.users.detail.groups.candidatesEmpty")}
    </p>
@else
    <div class="divide-y rounded-lg border">
        @for(Group candidate : candidates)
            <div class="flex items-center justify-between gap-4 px-4 py-2">
                <div class="flex flex-col gap-0.5 min-w-0">
                    <span class="font-mono text-xs font-medium text-foreground truncate">${candidate.name()}</span>
                    @if(candidate.description() != null && !candidate.description().isBlank())
                        <span class="text-xs text-muted-foreground truncate">${candidate.description()}</span>
                    @endif
                </div>
                <form method="post"
                      action="${userBaseUrl}/groups"
                      hx-post="${userBaseUrl}/groups"
                      hx-target="#user-groups-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      class="shrink-0">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <input type="hidden" name="groupId" value="${candidate.id().toString()}">
                    <input type="hidden" name="groupQ" value="${groupSearchQuery}">
                    <input type="hidden" name="groupPage" value="${groupPage}">
                    <input type="hidden" name="groupSize" value="${groupSize}">
                    <button type="submit" class="btn" data-variant="outline" data-size="xs">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.users.detail.groups.addAction")}</span>
                    </button>
                </form>
            </div>
        @endfor
    </div>
    @if(candidates.size() >= candidateLimit)
        <p class="mt-2 text-xs text-muted-foreground">
            ${localizer.localize("admin.users.detail.groups.candidatesLimitHint")}
        </p>
    @endif
@endif
