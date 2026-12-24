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

@if(candidates.isEmpty())
    <p class="py-8 px-4 text-center text-sm text-muted-foreground">
        ${localizer.localize("admin.groups.detail.members.candidatesEmpty")}
    </p>
@else
    <div class="space-y-0.5">
        @for(User candidate : candidates)
            <label class="flex items-center gap-3 rounded-md px-3 py-2 cursor-pointer transition-colors hover:bg-muted/60 has-[:checked]:bg-muted/80">
                <input type="checkbox"
                       class="input"
                       value="${candidate.id().toString()}"
                       data-multiselect-checkbox>
                <span class="flex flex-col gap-0.5 min-w-0 flex-1">
                    <span class="text-sm font-medium text-foreground truncate">${candidate.username()}</span>
                    @if(candidate.email() != null && !candidate.email().isBlank())
                        <span class="text-xs text-muted-foreground truncate">${candidate.email()}</span>
                    @endif
                </span>
            </label>
        @endfor
    </div>
    @if(candidates.size() >= candidateLimit)
        <p class="px-3 pt-2 pb-1 text-xs text-muted-foreground">
            ${localizer.localize("admin.groups.detail.members.candidatesLimitHint")}
        </p>
    @endif
@endif
