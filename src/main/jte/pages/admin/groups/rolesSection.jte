@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.application.RolePage
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Group group
@param RolePage rolePage
@param String roleSearchQuery = ""
@param String rolesErrorMessage = null
@param String rolesStatusMessage = null

!{String groupBaseUrl = "/admin/realms/" + realm.name() + "/groups/" + group.id().toString();}
!{String encodedRoleQuery = roleSearchQuery.isEmpty() ? "" : URLEncoder.encode(roleSearchQuery, StandardCharsets.UTF_8);}
!{String roleQueryParam = roleSearchQuery.isEmpty() ? "" : "&q=" + encodedRoleQuery;}
!{String detailRoleQueryParam = roleSearchQuery.isEmpty() ? "" : "&roleQ=" + encodedRoleQuery;}
!{String dialogId = "group-roles-assign-dialog";}

<section id="group-roles-section" class="space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1">
            <div class="flex items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.groups.detail.roles.title")}</h2>
                @if(rolePage.totalItems() > 0)
                    <span class="badge tabular-nums" data-variant="secondary">${rolePage.totalItems()}</span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.roles.description")}</p>
        </div>
        <button type="button"
                class="btn shrink-0 self-start"
                data-variant="primary"
                data-dialog-open="${dialogId}">
            @template.tag.icon(name = "plus", dataIcon = "inline-start")
            <span>${localizer.localize("admin.groups.detail.roles.assignRolesAction")}</span>
        </button>
    </div>

    @if(rolesErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${rolesErrorMessage}</section>
        </div>
    @endif

    @if(rolePage.totalItems() > 0 || !roleSearchQuery.isEmpty())
        <form method="get"
              action="${groupBaseUrl}/roles"
              hx-get="${groupBaseUrl}/roles"
              hx-target="#group-roles-section"
              hx-indicator="#group-roles-search-spinner, #group-roles-list"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input type="hidden" name="size" value="${rolePage.pageSize()}">
            <label for="group-roles-search" class="sr-only">${localizer.localize("admin.groups.detail.roles.filterPlaceholder")}</label>
            <div class="input-group w-full sm:max-w-xs">
                <input id="group-roles-search"
                       type="search"
                       name="q"
                       value="${roleSearchQuery}"
                       placeholder="${localizer.text("admin.groups.detail.roles.filterPlaceholder")}">
                <span id="group-roles-search-spinner"
                      data-align="inline-end"
                      class="warden-search-spinner text-muted-foreground"
                      aria-hidden="true">
                    @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                </span>
            </div>
            <div class="flex items-center gap-2">
                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.groups.filter.apply")}</button>
                @if(!roleSearchQuery.isEmpty())
                    <a href="${groupBaseUrl}?roleSize=${rolePage.pageSize()}"
                       hx-get="${groupBaseUrl}/roles?size=${rolePage.pageSize()}"
                       hx-target="#group-roles-section"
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

    <div id="group-roles-list" class="rounded-xl border bg-card overflow-hidden warden-search-target">
        @if(rolePage.items().isEmpty())
            <div class="py-8 px-6">
                @if(!roleSearchQuery.isEmpty())
                    @template.components.empty_state(
                        iconName = "shield",
                        title = localizer.text("admin.groups.detail.roles.emptySearchTitle"),
                        description = localizer.text("admin.groups.detail.roles.emptySearch", roleSearchQuery),
                        bordered = false
                    )
                @else
                    @template.components.empty_state(
                        iconName = "shield",
                        title = localizer.text("admin.groups.detail.roles.emptyTitle"),
                        description = localizer.text("admin.groups.detail.roles.empty"),
                        bordered = false
                    )
                @endif
            </div>
        @else
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.groups.detail.roles.table.role")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.groups.detail.roles.table.description")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(Role role : rolePage.items())
                            <tr>
                                <td class="text-left">
                                    <span class="text-sm font-medium text-foreground">${role.name()}</span>
                                </td>
                                <td class="text-left text-sm text-muted-foreground max-w-[20rem] truncate"
                                    title="${role.description() != null && !role.description().isBlank() ? role.description() : ""}">
                                    ${role.description() != null && !role.description().isBlank() ? role.description() : "—"}
                                </td>
                                <td class="text-right">
                                    <form method="post"
                                          action="${groupBaseUrl}/roles/${role.id().toString()}/delete"
                                          hx-delete="${groupBaseUrl}/roles/${role.id().toString()}"
                                          hx-target="#group-roles-section"
                                          hx-swap="outerHTML"
                                          hx-disinherit="hx-target hx-swap"
                                          class="inline-block">
                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                        <input type="hidden" name="roleQ" value="${roleSearchQuery}">
                                        <input type="hidden" name="rolePage" value="${rolePage.page()}">
                                        <input type="hidden" name="roleSize" value="${rolePage.pageSize()}">
                                        <button type="submit" class="btn text-muted-foreground hover:text-destructive" data-variant="ghost" data-size="xs">
                                            ${localizer.localize("admin.groups.detail.roles.removeAction")}
                                        </button>
                                    </form>
                                </td>
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>

            @if(rolePage.totalPages() > 1)
                <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <p class="text-xs text-muted-foreground tabular-nums">
                        ${localizer.localize("admin.groups.pagination.summary", rolePage.page() + 1, rolePage.totalPages(), rolePage.totalItems())}
                    </p>
                    <div class="flex items-center gap-2">
                        @if(rolePage.hasPrevious())
                            <a href="${groupBaseUrl}?rolePage=${rolePage.page() - 1}&roleSize=${rolePage.pageSize()}${detailRoleQueryParam}"
                               hx-get="${groupBaseUrl}/roles?page=${rolePage.page() - 1}&size=${rolePage.pageSize()}${roleQueryParam}"
                               hx-target="#group-roles-section"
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
                        @if(rolePage.hasNext())
                            <a href="${groupBaseUrl}?rolePage=${rolePage.page() + 1}&roleSize=${rolePage.pageSize()}${detailRoleQueryParam}"
                               hx-get="${groupBaseUrl}/roles?page=${rolePage.page() + 1}&size=${rolePage.pageSize()}${roleQueryParam}"
                               hx-target="#group-roles-section"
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
            data-multiselect-param="roleIds">
        <div class="sm:max-w-lg">
            <header>
                <h2 id="${dialogId}-title">${localizer.localize("admin.groups.detail.roles.modalTitle")}</h2>
                <p id="${dialogId}-description">${localizer.localize("admin.groups.detail.roles.modalDescription")}</p>
            </header>
            <section class="space-y-3 min-w-0">
                <div>
                    <label for="group-role-candidate-search" class="sr-only">${localizer.localize("admin.groups.detail.roles.candidatePlaceholder")}</label>
                    <div class="input-group">
                        <span data-align="inline-start" aria-hidden="true">
                            @template.tag.icon(name = "search", className = "size-4 shrink-0")
                        </span>
                        <input id="group-role-candidate-search"
                               type="search"
                               name="q"
                               autocomplete="off"
                               data-multiselect-search
                               placeholder="${localizer.text("admin.groups.detail.roles.candidatePlaceholder")}"
                               hx-get="${groupBaseUrl}/roles/candidates?rolePage=${rolePage.page()}&roleSize=${rolePage.pageSize()}${detailRoleQueryParam}"
                               hx-trigger="input changed delay:250ms, search, warden:load"
                               hx-target="#group-role-candidates"
                               hx-indicator="#group-role-candidate-spinner, #group-role-candidates"
                               hx-swap="innerHTML"
                               hx-disinherit="hx-target hx-swap">
                        <span id="group-role-candidate-spinner"
                              data-align="inline-end"
                              class="warden-search-spinner text-muted-foreground"
                              aria-hidden="true">
                            @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                        </span>
                    </div>
                </div>
                <div id="group-role-candidates"
                     class="max-h-72 sm:max-h-80 overflow-y-auto empty:hidden warden-search-target"
                     aria-live="polite"></div>
                <form id="${dialogId}-form"
                      method="post"
                      action="${groupBaseUrl}/roles"
                      hx-post="${groupBaseUrl}/roles"
                      hx-target="#group-roles-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      class="hidden">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <input type="hidden" name="roleQ" value="${roleSearchQuery}">
                    <input type="hidden" name="rolePage" value="${rolePage.page()}">
                    <input type="hidden" name="roleSize" value="${rolePage.pageSize()}">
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
                            data-label-empty="${localizer.text("admin.multiselect.assign")}"
                            data-label-count="${localizer.text("admin.multiselect.assignCount")}"
                            disabled>
                        ${localizer.localize("admin.multiselect.assign")}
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
