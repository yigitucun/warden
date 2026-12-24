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
@param List<Role> candidates = List.of()
@param String candidateQuery = ""
@param String roleSearchQuery = ""
@param int rolePage = 0
@param int roleSize = 25
@param int candidateLimit = 20

!{String groupBaseUrl = "/admin/realms/" + realm.name() + "/groups/" + group.id().toString();}

@if(candidates.isEmpty())
    <p class="text-xs text-muted-foreground">
        ${localizer.localize("admin.groups.detail.roles.candidatesEmpty")}
    </p>
@else
    <div class="divide-y rounded-lg border">
        @for(Role candidate : candidates)
            <div class="flex items-center justify-between gap-4 px-4 py-2">
                <div class="flex flex-col gap-0.5 min-w-0">
                    <span class="font-mono text-xs font-medium text-foreground truncate">${candidate.name()}</span>
                    @if(candidate.description() != null && !candidate.description().isBlank())
                        <span class="text-xs text-muted-foreground truncate">${candidate.description()}</span>
                    @endif
                </div>
                <form method="post"
                      action="${groupBaseUrl}/roles"
                      hx-post="${groupBaseUrl}/roles"
                      hx-target="#group-roles-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      class="shrink-0">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <input type="hidden" name="roleId" value="${candidate.id().toString()}">
                    <input type="hidden" name="roleQ" value="${roleSearchQuery}">
                    <input type="hidden" name="rolePage" value="${rolePage}">
                    <input type="hidden" name="roleSize" value="${roleSize}">
                    <button type="submit" class="btn" data-variant="outline" data-size="xs">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.groups.detail.roles.assignAction")}</span>
                    </button>
                </form>
            </div>
        @endfor
    </div>
    @if(candidates.size() >= candidateLimit)
        <p class="mt-2 text-xs text-muted-foreground">
            ${localizer.localize("admin.groups.detail.roles.candidatesLimitHint")}
        </p>
    @endif
@endif
