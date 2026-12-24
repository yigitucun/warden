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
@param List<User> candidates = List.of()
@param String candidateQuery = ""
@param String memberSearchQuery = ""
@param int memberPage = 0
@param int memberSize = 25
@param int candidateLimit = 20

!{String groupBaseUrl = "/admin/realms/" + realm.name() + "/groups/" + group.id().toString();}

@if(candidates.isEmpty())
    <p class="text-xs text-muted-foreground">
        ${localizer.localize("admin.groups.detail.members.candidatesEmpty")}
    </p>
@else
    <div class="divide-y rounded-lg border">
        @for(User candidate : candidates)
            <div class="flex items-center justify-between gap-4 px-4 py-2">
                <div class="flex flex-col gap-0.5 min-w-0">
                    <span class="font-mono text-xs font-medium text-foreground truncate">${candidate.username()}</span>
                    @if(candidate.email() != null && !candidate.email().isBlank())
                        <span class="text-xs text-muted-foreground truncate">${candidate.email()}</span>
                    @endif
                </div>
                <form method="post"
                      action="${groupBaseUrl}/members"
                      hx-post="${groupBaseUrl}/members"
                      hx-target="#group-members-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      class="shrink-0">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <input type="hidden" name="userId" value="${candidate.id().toString()}">
                    <input type="hidden" name="memberQ" value="${memberSearchQuery}">
                    <input type="hidden" name="memberPage" value="${memberPage}">
                    <input type="hidden" name="memberSize" value="${memberSize}">
                    <button type="submit" class="btn" data-variant="outline" data-size="xs">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.groups.detail.members.addAction")}</span>
                    </button>
                </form>
            </div>
        @endfor
    </div>
    @if(candidates.size() >= candidateLimit)
        <p class="mt-2 text-xs text-muted-foreground">
            ${localizer.localize("admin.groups.detail.members.candidatesLimitHint")}
        </p>
    @endif
@endif
