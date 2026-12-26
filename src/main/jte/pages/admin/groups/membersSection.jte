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
!{String dialogId = "group-members-add-dialog";}

<section id="group-members-section" class="space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1">
            <div class="flex items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.groups.detail.members.title")}</h2>
                @if(memberPage.totalItems() > 0)
                    <span class="badge tabular-nums" data-variant="secondary">${memberPage.totalItems()}</span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.members.description")}</p>
        </div>
        <button type="button"
                class="btn shrink-0 self-start"
                data-variant="primary"
                data-dialog-open="${dialogId}">
            @template.tag.icon(name = "plus", dataIcon = "inline-start")
            <span>${localizer.localize("admin.groups.detail.members.addMembersAction")}</span>
        </button>
    </div>

    @if(membersErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${membersErrorMessage}</section>
        </div>
    @endif

    @if(memberPage.totalItems() > 0 || !memberSearchQuery.isEmpty())
        <form method="get"
              action="${groupBaseUrl}/members"
              hx-get="${groupBaseUrl}/members"
              hx-target="#group-members-section"
              hx-indicator="#group-members-search-spinner, #group-members-list"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input type="hidden" name="size" value="${memberPage.pageSize()}">
            <label for="group-members-search" class="sr-only">${localizer.localize("admin.groups.detail.members.filterPlaceholder")}</label>
            <div class="input-group w-full sm:max-w-xs">
                <input id="group-members-search"
                       type="search"
                       name="q"
                       value="${memberSearchQuery}"
                       placeholder="${localizer.text("admin.groups.detail.members.filterPlaceholder")}">
                <span id="group-members-search-spinner"
                      data-align="inline-end"
                      class="warden-search-spinner text-muted-foreground"
                      aria-hidden="true">
                    @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                </span>
            </div>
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

    <div id="group-members-list" class="rounded-xl border bg-card overflow-hidden warden-search-target">
        @if(memberPage.items().isEmpty())
            <div class="py-8 px-6">
                @if(!memberSearchQuery.isEmpty())
                    @template.components.empty_state(
                        iconName = "users",
                        title = localizer.text("admin.groups.detail.members.emptySearchTitle"),
                        description = localizer.text("admin.groups.detail.members.emptySearch", memberSearchQuery),
                        bordered = false
                    )
                @else
                    @template.components.empty_state(
                        iconName = "users",
                        title = localizer.text("admin.groups.detail.members.emptyTitle"),
                        description = localizer.text("admin.groups.detail.members.empty"),
                        bordered = false
                    )
                @endif
            </div>
        @else
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.groups.detail.members.table.user")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.groups.detail.members.table.email")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(User member : memberPage.items())
                            <tr>
                                <td class="text-left">
                                    <a href="/admin/realms/${realm.name()}/users/${member.id().toString()}"
                                       class="text-sm font-medium text-foreground hover:underline">
                                        ${member.username()}
                                    </a>
                                </td>
                                <td class="text-left text-sm text-muted-foreground max-w-[16rem] truncate"
                                    title="${member.email() != null && !member.email().isBlank() ? member.email() : ""}">
                                    ${member.email() != null && !member.email().isBlank() ? member.email() : "—"}
                                </td>
                                <td class="text-right">
                                    <form method="post"
                                          action="${groupBaseUrl}/members/${member.id().toString()}/delete"
                                          hx-delete="${groupBaseUrl}/members/${member.id().toString()}"
                                          hx-target="#group-members-section"
                                          hx-swap="outerHTML"
                                          hx-disinherit="hx-target hx-swap"
                                          class="inline-block">
                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                        <input type="hidden" name="memberQ" value="${memberSearchQuery}">
                                        <input type="hidden" name="memberPage" value="${memberPage.page()}">
                                        <input type="hidden" name="memberSize" value="${memberPage.pageSize()}">
                                        <button type="submit" class="btn text-muted-foreground hover:text-destructive" data-variant="ghost" data-size="xs">
                                            ${localizer.localize("admin.groups.detail.members.removeAction")}
                                        </button>
                                    </form>
                                </td>
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>

            @if(memberPage.totalPages() > 1)
                <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <p class="text-xs text-muted-foreground tabular-nums">
                        ${localizer.localize("admin.groups.pagination.summary", memberPage.page() + 1, memberPage.totalPages(), memberPage.totalItems())}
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
            @endif
        @endif
    </div>

    <dialog id="${dialogId}"
            class="dialog"
            aria-labelledby="${dialogId}-title"
            aria-describedby="${dialogId}-description"
            data-multiselect-modal
            data-multiselect-param="userIds">
        <div class="sm:max-w-lg">
            <header>
                <h2 id="${dialogId}-title">${localizer.localize("admin.groups.detail.members.modalTitle")}</h2>
                <p id="${dialogId}-description">${localizer.localize("admin.groups.detail.members.modalDescription")}</p>
            </header>
            <section class="space-y-3 min-w-0">
                <div>
                    <label for="group-member-candidate-search" class="sr-only">${localizer.localize("admin.groups.detail.members.candidatePlaceholder")}</label>
                    <div class="input-group">
                        <span data-align="inline-start" aria-hidden="true">
                            @template.tag.icon(name = "search", className = "size-4 shrink-0")
                        </span>
                        <input id="group-member-candidate-search"
                               type="search"
                               name="q"
                               autocomplete="off"
                               data-multiselect-search
                               placeholder="${localizer.text("admin.groups.detail.members.candidatePlaceholder")}"
                               hx-get="${groupBaseUrl}/members/candidates?memberPage=${memberPage.page()}&memberSize=${memberPage.pageSize()}${detailMemberQueryParam}"
                               hx-trigger="input changed delay:250ms, search, warden:load"
                               hx-target="#group-member-candidates"
                               hx-indicator="#group-member-candidate-spinner, #group-member-candidates"
                               hx-swap="innerHTML"
                               hx-disinherit="hx-target hx-swap">
                        <span id="group-member-candidate-spinner"
                              data-align="inline-end"
                              class="warden-search-spinner text-muted-foreground"
                              aria-hidden="true">
                            @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                        </span>
                    </div>
                </div>
                <div id="group-member-candidates"
                     class="max-h-72 sm:max-h-80 overflow-y-auto empty:hidden warden-search-target"
                     aria-live="polite"></div>
                <form id="${dialogId}-form"
                      method="post"
                      action="${groupBaseUrl}/members"
                      hx-post="${groupBaseUrl}/members"
                      hx-target="#group-members-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      class="hidden">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <input type="hidden" name="memberQ" value="${memberSearchQuery}">
                    <input type="hidden" name="memberPage" value="${memberPage.page()}">
                    <input type="hidden" name="memberSize" value="${memberPage.pageSize()}">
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
