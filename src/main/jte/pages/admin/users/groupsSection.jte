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
!{String dialogId = "user-groups-add-dialog";}

<section id="user-groups-section" class="space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1">
            <div class="flex items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.groups.title")}</h2>
                @if(groupPage.totalItems() > 0)
                    <span class="badge tabular-nums" data-variant="secondary">${groupPage.totalItems()}</span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.groups.description")}</p>
        </div>
        <button type="button"
                class="btn shrink-0 self-start"
                data-variant="primary"
                data-dialog-open="${dialogId}">
            @template.tag.icon(name = "plus", dataIcon = "inline-start")
            <span>${localizer.localize("admin.users.detail.groups.addAction")}</span>
        </button>
    </div>

    @if(groupsErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${groupsErrorMessage}</section>
        </div>
    @endif

    @if(groupPage.totalItems() > 0 || !groupSearchQuery.isEmpty())
        <form method="get"
              action="${userBaseUrl}/groups"
              hx-get="${userBaseUrl}/groups"
              hx-target="#user-groups-section"
              hx-indicator="#user-groups-search-spinner, #user-groups-list"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input type="hidden" name="size" value="${groupPage.pageSize()}">
            <label for="user-groups-search" class="sr-only">${localizer.localize("admin.users.detail.groups.filterPlaceholder")}</label>
            <div class="input-group w-full sm:max-w-xs">
                <input id="user-groups-search"
                       type="search"
                       name="q"
                       value="${groupSearchQuery}"
                       placeholder="${localizer.text("admin.users.detail.groups.filterPlaceholder")}">
                <span id="user-groups-search-spinner"
                      data-align="inline-end"
                      class="warden-search-spinner text-muted-foreground"
                      aria-hidden="true">
                    @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                </span>
            </div>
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

    <div id="user-groups-list" class="rounded-xl border bg-card overflow-hidden warden-search-target">
        @if(groupPage.items().isEmpty())
            <div class="py-8 px-6">
                @if(!groupSearchQuery.isEmpty())
                    @template.components.empty_state(
                        iconName = "groups",
                        title = localizer.text("admin.users.detail.groups.emptySearchTitle"),
                        description = localizer.text("admin.users.detail.groups.emptySearch", groupSearchQuery),
                        bordered = false
                    )
                @else
                    @template.components.empty_state(
                        iconName = "groups",
                        title = localizer.text("admin.users.detail.groups.emptyTitle"),
                        description = localizer.text("admin.users.detail.groups.empty"),
                        bordered = false
                    )
                @endif
            </div>
        @else
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.users.detail.groups.table.group")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.users.detail.groups.table.description")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(Group group : groupPage.items())
                            <tr>
                                <td class="text-left">
                                    <a href="/admin/realms/${realm.name()}/groups/${group.id().toString()}"
                                       class="text-sm font-medium text-foreground hover:underline">
                                        ${group.name()}
                                    </a>
                                </td>
                                <td class="text-left text-sm text-muted-foreground max-w-[20rem] truncate"
                                    title="${group.description() != null && !group.description().isBlank() ? group.description() : ""}">
                                    ${group.description() != null && !group.description().isBlank() ? group.description() : "—"}
                                </td>
                                <td class="text-right">
                                    <form method="post"
                                          action="${userBaseUrl}/groups/${group.id().toString()}/delete"
                                          hx-delete="${userBaseUrl}/groups/${group.id().toString()}"
                                          hx-target="#user-groups-section"
                                          hx-swap="outerHTML"
                                          hx-disinherit="hx-target hx-swap"
                                          class="inline-block">
                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                        <input type="hidden" name="groupQ" value="${groupSearchQuery}">
                                        <input type="hidden" name="groupPage" value="${groupPage.page()}">
                                        <input type="hidden" name="groupSize" value="${groupPage.pageSize()}">
                                        <button type="submit" class="btn text-muted-foreground hover:text-destructive" data-variant="ghost" data-size="xs">
                                            ${localizer.localize("admin.users.detail.groups.removeAction")}
                                        </button>
                                    </form>
                                </td>
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>

            @if(groupPage.totalPages() > 1)
                <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <p class="text-xs text-muted-foreground tabular-nums">
                        ${localizer.localize("admin.groups.pagination.summary", groupPage.page() + 1, groupPage.totalPages(), groupPage.totalItems())}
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
            @endif
        @endif
    </div>

    <dialog id="${dialogId}"
            class="dialog"
            aria-labelledby="${dialogId}-title"
            aria-describedby="${dialogId}-description"
            data-multiselect-modal
            data-multiselect-param="groupIds">
        <div class="sm:max-w-lg">
            <header>
                <h2 id="${dialogId}-title">${localizer.localize("admin.users.detail.groups.modalTitle")}</h2>
                <p id="${dialogId}-description">${localizer.localize("admin.users.detail.groups.modalDescription")}</p>
            </header>
            <section class="space-y-3 min-w-0">
                <div>
                    <label for="user-group-candidate-search" class="sr-only">${localizer.localize("admin.users.detail.groups.candidatePlaceholder")}</label>
                    <div class="input-group">
                        <span data-align="inline-start" aria-hidden="true">
                            @template.tag.icon(name = "search", className = "size-4 shrink-0")
                        </span>
                        <input id="user-group-candidate-search"
                               type="search"
                               name="q"
                               autocomplete="off"
                               data-multiselect-search
                               placeholder="${localizer.text("admin.users.detail.groups.candidatePlaceholder")}"
                               hx-get="${userBaseUrl}/groups/candidates?groupPage=${groupPage.page()}&groupSize=${groupPage.pageSize()}${detailGroupQueryParam}"
                               hx-trigger="input changed delay:250ms, search, warden:load"
                               hx-target="#user-group-candidates"
                               hx-indicator="#user-group-candidate-spinner, #user-group-candidates"
                               hx-swap="innerHTML"
                               hx-disinherit="hx-target hx-swap">
                        <span id="user-group-candidate-spinner"
                              data-align="inline-end"
                              class="warden-search-spinner text-muted-foreground"
                              aria-hidden="true">
                            @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                        </span>
                    </div>
                </div>
                <div id="user-group-candidates"
                     class="max-h-72 sm:max-h-80 overflow-y-auto empty:hidden warden-search-target"
                     aria-live="polite"></div>
                <form id="${dialogId}-form"
                      method="post"
                      action="${userBaseUrl}/groups"
                      hx-post="${userBaseUrl}/groups"
                      hx-target="#user-groups-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      class="hidden">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <input type="hidden" name="groupQ" value="${groupSearchQuery}">
                    <input type="hidden" name="groupPage" value="${groupPage.page()}">
                    <input type="hidden" name="groupSize" value="${groupPage.pageSize()}">
                    <div data-multiselect-inputs class="hidden"></div>
                </form>
            </section>
            <footer class="sm:justify-between items-center">
                <div class="flex items-center gap-2 min-w-0">
                    <span data-multiselect-count
                          data-empty-label="${localizer.text("admin.multiselect.noneSelected")}"
                          data-label-template="${localizer.text("admin.multiselect.selectedCount")}"
                          class="text-xs text-muted-foreground tabular-nums">
                        ${localizer.localize("admin.multiselect.noneSelected")}
                    </span>
                    <button type="button"
                            data-multiselect-clear
                            class="btn hidden"
                            data-variant="ghost"
                            data-size="xs">
                        ${localizer.localize("admin.multiselect.clear")}
                    </button>
                </div>
                <div class="flex items-center gap-2 shrink-0">
                    <button type="button" class="btn" data-variant="outline" data-dialog-close>
                        ${localizer.localize("common.cancel")}
                    </button>
                    <button type="submit"
                            form="${dialogId}-form"
                            class="btn"
                            data-variant="primary"
                            data-multiselect-submit
                            data-label-empty="${localizer.text("admin.multiselect.add")}"
                            data-label-count="${localizer.text("admin.multiselect.addCount")}"
                            disabled>
                        ${localizer.localize("admin.multiselect.add")}
                    </button>
                </div>
            </footer>
            <button type="button"
                    class="btn"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-label="${localizer.text("common.close")}"
                    data-dialog-close>
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>
</section>
