@import java.util.List
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param Realm realm
@param Organization organization
@param List<User> candidates = List.of()
@param String candidateQuery = ""
@param boolean hasMoreCandidates = false
@param int candidateLimit = 25

@if(candidates.isEmpty())
    <p class="text-xs text-muted-foreground py-4 text-center">
        @if(candidateQuery.isEmpty())
            ${localizer.localize("admin.organizations.members.modal.noCandidates")}
        @else
            ${localizer.localize("admin.organizations.members.modal.noMatchingCandidates", candidateQuery)}
        @endif
    </p>
@else
    <div class="max-h-56 overflow-y-auto rounded-lg border divide-y divide-border">
        @for(User user : candidates)
            <label class="flex items-start gap-2.5 px-3 py-2 text-sm hover:bg-muted/40">
                <input type="checkbox" class="input shrink-0 mt-0.5" name="userIds" value="${user.id().toString()}">
                <span class="min-w-0">
                    <span class="block font-medium text-foreground truncate">${user.username()}</span>
                    @if(user.email() != null && !user.email().isBlank())
                        <span class="block text-xs text-muted-foreground truncate">${user.email()}</span>
                    @endif
                </span>
            </label>
        @endfor
    </div>
    @if(hasMoreCandidates)
        <p class="text-xs text-muted-foreground pt-2">
            ${localizer.localize("admin.organizations.members.modal.refineSearchHint", candidateLimit)}
        </p>
    @endif
@endif
