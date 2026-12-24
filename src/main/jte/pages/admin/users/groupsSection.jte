@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.application.GroupPage
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param GroupPage groupPage
@param String groupSearchQuery = ""
@param String groupsErrorMessage = null
@param String groupsStatusMessage = null

!{String userBaseUrl = "/admin/realms/" + realm.name() + "/users/" + user.id().toString();}
!{String encodedGroupQuery = groupSearchQuery.isEmpty() ? "" : URLEncoder.encode(groupSearchQuery, StandardCharsets.UTF_8);}
!{String groupQueryParam = groupSearchQuery.isEmpty() ? "" : "&q=" + encodedGroupQuery;}
!{String detailGroupQueryParam = groupSearchQuery.isEmpty() ? "" : "&groupQ=" + encodedGroupQuery;}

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

    @if(groupPage.totalItems() > 0 || !groupSearchQuery.isEmpty())
        <form method="get"
              action="${userBaseUrl}/groups"
              hx-get="${userBaseUrl}/groups"
              hx-target="#user-groups-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input type="hidden" name="size" value="${groupPage.pageSize()}">
            <label for="user-groups-search" class="sr-only">${localizer.localize("admin.users.detail.groups.filterPlaceholder")}</label>
            <input id="user-groups-search"
                   type="search"
                   name="q"
                   value="${groupSearchQuery}"
                   placeholder="${localizer.text("admin.users.detail.groups.filterPlaceholder")}"
                   class="input w-full sm:max-w-sm">
            <div class="flex items-center gap-2">
                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.groups.filter.apply")}</button>
                @if(!groupSearchQuery.isEmpty())
                    <a href="${userBaseUrl}?tab=groups&groupSize=${groupPage.pageSize()}"
                       hx-get="${userBaseUrl}/groups?size=${groupPage.pageSize()}"
                       hx-target="#user-groups-section"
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

    @if(groupPage.items().isEmpty())
        @if(!groupSearchQuery.isEmpty())
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.groups.emptySearch", groupSearchQuery)}</p>
        @else
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.groups.empty")}</p>
        @endif
    @else
        <div class="rounded-lg border overflow-hidden">
            <div class="divide-y">
                @for(Group group : groupPage.items())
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
                              action="${userBaseUrl}/groups/${group.id().toString()}/delete"
                              hx-delete="${userBaseUrl}/groups/${group.id().toString()}"
                              hx-target="#user-groups-section"
                              hx-swap="outerHTML"
                              hx-disinherit="hx-target hx-swap"
                              class="shrink-0">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <input type="hidden" name="groupQ" value="${groupSearchQuery}">
                            <input type="hidden" name="groupPage" value="${groupPage.page()}">
                            <input type="hidden" name="groupSize" value="${groupPage.pageSize()}">
                            <button type="submit" class="btn" data-variant="ghost">
                                ${localizer.localize("admin.users.detail.groups.removeAction")}
                            </button>
                        </form>
                    </div>
                @endfor
            </div>

            <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <p class="text-xs text-muted-foreground tabular-nums">
                    ${localizer.localize("admin.groups.pagination.summary", groupPage.page() + 1, Math.max(groupPage.totalPages(), 1), groupPage.totalItems())}
                </p>
                <div class="flex items-center gap-2">
                    @if(groupPage.hasPrevious())
                        <a href="${userBaseUrl}?tab=groups&groupPage=${groupPage.page() - 1}&groupSize=${groupPage.pageSize()}${detailGroupQueryParam}"
                           hx-get="${userBaseUrl}/groups?page=${groupPage.page() - 1}&size=${groupPage.pageSize()}${groupQueryParam}"
                           hx-target="#user-groups-section"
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
                    @if(groupPage.hasNext())
                        <a href="${userBaseUrl}?tab=groups&groupPage=${groupPage.page() + 1}&groupSize=${groupPage.pageSize()}${detailGroupQueryParam}"
                           hx-get="${userBaseUrl}/groups?page=${groupPage.page() + 1}&size=${groupPage.pageSize()}${groupQueryParam}"
                           hx-target="#user-groups-section"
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
            <label for="user-group-candidate-search" class="text-sm font-medium text-foreground">
                ${localizer.localize("admin.users.detail.groups.addTitle")}
            </label>
            <input id="user-group-candidate-search"
                   type="search"
                   name="q"
                   autocomplete="off"
                   placeholder="${localizer.text("admin.users.detail.groups.candidatePlaceholder")}"
                   hx-get="${userBaseUrl}/groups/candidates?groupPage=${groupPage.page()}&groupSize=${groupPage.pageSize()}${detailGroupQueryParam}"
                   hx-trigger="input changed delay:250ms, search, focus once"
                   hx-target="#user-group-candidates"
                   hx-swap="innerHTML"
                   hx-disinherit="hx-target hx-swap"
                   class="input w-full sm:max-w-sm">
        </div>
        <div id="user-group-candidates" aria-live="polite"></div>
    </div>
</section>
