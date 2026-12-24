@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.application.UserPage
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Group group
@param UserPage memberPage
@param String memberSearchQuery = ""
@param String membersErrorMessage = null
@param String membersStatusMessage = null

!{String groupBaseUrl = "/admin/realms/" + realm.name() + "/groups/" + group.id().toString();}
!{String encodedMemberQuery = memberSearchQuery.isEmpty() ? "" : URLEncoder.encode(memberSearchQuery, StandardCharsets.UTF_8);}
!{String memberQueryParam = memberSearchQuery.isEmpty() ? "" : "&q=" + encodedMemberQuery;}
!{String detailMemberQueryParam = memberSearchQuery.isEmpty() ? "" : "&memberQ=" + encodedMemberQuery;}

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

    @if(memberPage.totalItems() > 0 || !memberSearchQuery.isEmpty())
        <form method="get"
              action="${groupBaseUrl}/members"
              hx-get="${groupBaseUrl}/members"
              hx-target="#group-members-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input type="hidden" name="size" value="${memberPage.pageSize()}">
            <label for="group-members-search" class="sr-only">${localizer.localize("admin.groups.detail.members.filterPlaceholder")}</label>
            <input id="group-members-search"
                   type="search"
                   name="q"
                   value="${memberSearchQuery}"
                   placeholder="${localizer.text("admin.groups.detail.members.filterPlaceholder")}"
                   class="input w-full sm:max-w-sm">
            <div class="flex items-center gap-2">
                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.groups.filter.apply")}</button>
                @if(!memberSearchQuery.isEmpty())
                    <a href="${groupBaseUrl}?memberSize=${memberPage.pageSize()}"
                       hx-get="${groupBaseUrl}/members?size=${memberPage.pageSize()}"
                       hx-target="#group-members-section"
                       hx-swap="outerHTML"
                       hx-disinherit="hx-target hx-swap"
                       class="btn"
                       data-variant="ghost">
                        ${localizer.localize("admin.groups.filter.clear")}
                    </a>
                @endif
            </div>
        </form>
    @endif

    @if(memberPage.items().isEmpty())
        @if(!memberSearchQuery.isEmpty())
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.members.emptySearch", memberSearchQuery)}</p>
        @else
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.members.empty")}</p>
        @endif
    @else
        <div class="rounded-lg border overflow-hidden">
            <div class="divide-y">
                @for(User member : memberPage.items())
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
                              action="${groupBaseUrl}/members/${member.id().toString()}/delete"
                              hx-delete="${groupBaseUrl}/members/${member.id().toString()}"
                              hx-target="#group-members-section"
                              hx-swap="outerHTML"
                              hx-disinherit="hx-target hx-swap"
                              class="shrink-0">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <input type="hidden" name="memberQ" value="${memberSearchQuery}">
                            <input type="hidden" name="memberPage" value="${memberPage.page()}">
                            <input type="hidden" name="memberSize" value="${memberPage.pageSize()}">
                            <button type="submit" class="btn" data-variant="ghost">
                                ${localizer.localize("admin.groups.detail.members.removeAction")}
                            </button>
                        </form>
                    </div>
                @endfor
            </div>

            <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <p class="text-xs text-muted-foreground tabular-nums">
                    ${localizer.localize("admin.groups.pagination.summary", memberPage.page() + 1, Math.max(memberPage.totalPages(), 1), memberPage.totalItems())}
                </p>
                <div class="flex items-center gap-2">
                    @if(memberPage.hasPrevious())
                        <a href="${groupBaseUrl}?memberPage=${memberPage.page() - 1}&memberSize=${memberPage.pageSize()}${detailMemberQueryParam}"
                           hx-get="${groupBaseUrl}/members?page=${memberPage.page() - 1}&size=${memberPage.pageSize()}${memberQueryParam}"
                           hx-target="#group-members-section"
                           hx-swap="outerHTML"
                           hx-disinherit="hx-target hx-swap"
                           class="btn"
                           data-variant="outline">
                            ${localizer.localize("admin.groups.pagination.previous")}
                        </a>
                    @else
                        <button type="button" class="btn" data-variant="outline" disabled>
                            ${localizer.localize("admin.groups.pagination.previous")}
                        </button>
                    @endif
                    @if(memberPage.hasNext())
                        <a href="${groupBaseUrl}?memberPage=${memberPage.page() + 1}&memberSize=${memberPage.pageSize()}${detailMemberQueryParam}"
                           hx-get="${groupBaseUrl}/members?page=${memberPage.page() + 1}&size=${memberPage.pageSize()}${memberQueryParam}"
                           hx-target="#group-members-section"
                           hx-swap="outerHTML"
                           hx-disinherit="hx-target hx-swap"
                           class="btn"
                           data-variant="outline">
                            ${localizer.localize("admin.groups.pagination.next")}
                        </a>
                    @else
                        <button type="button" class="btn" data-variant="outline" disabled>
                            ${localizer.localize("admin.groups.pagination.next")}
                        </button>
                    @endif
                </div>
            </div>
        </div>
    @endif

    <div class="space-y-3 border-t pt-4">
        <div class="space-y-1">
            <label for="group-member-candidate-search" class="text-sm font-medium text-foreground">
                ${localizer.localize("admin.groups.detail.members.addTitle")}
            </label>
            <input id="group-member-candidate-search"
                   type="search"
                   name="q"
                   autocomplete="off"
                   placeholder="${localizer.text("admin.groups.detail.members.candidatePlaceholder")}"
                   hx-get="${groupBaseUrl}/members/candidates?memberPage=${memberPage.page()}&memberSize=${memberPage.pageSize()}${detailMemberQueryParam}"
                   hx-trigger="input changed delay:250ms, search, focus once"
                   hx-target="#group-member-candidates"
                   hx-swap="innerHTML"
                   hx-disinherit="hx-target hx-swap"
                   class="input w-full sm:max-w-sm">
        </div>
        <div id="group-member-candidates" aria-live="polite"></div>
    </div>
</section>
