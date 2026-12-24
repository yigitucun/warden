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

<section id="group-roles-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.groups.detail.roles.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.roles.description")}</p>
    </div>

    @if(rolesErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${rolesErrorMessage}</section>
        </div>
    @endif

    @if(rolesStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${rolesStatusMessage}</section>
        </div>
    @endif

    @if(rolePage.totalItems() > 0 || !roleSearchQuery.isEmpty())
        <form method="get"
              action="${groupBaseUrl}/roles"
              hx-get="${groupBaseUrl}/roles"
              hx-target="#group-roles-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input type="hidden" name="size" value="${rolePage.pageSize()}">
            <label for="group-roles-search" class="sr-only">${localizer.localize("admin.groups.detail.roles.filterPlaceholder")}</label>
            <input id="group-roles-search"
                   type="search"
                   name="q"
                   value="${roleSearchQuery}"
                   placeholder="${localizer.text("admin.groups.detail.roles.filterPlaceholder")}"
                   class="input w-full sm:max-w-sm">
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

    @if(rolePage.items().isEmpty())
        @if(!roleSearchQuery.isEmpty())
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.roles.emptySearch", roleSearchQuery)}</p>
        @else
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.roles.empty")}</p>
        @endif
    @else
        <div class="rounded-lg border overflow-hidden">
            <div class="divide-y">
                @for(Role role : rolePage.items())
                    <div class="flex items-center justify-between gap-4 px-4 py-2.5">
                        <div class="flex flex-col gap-0.5 min-w-0">
                            <span class="font-mono text-xs font-medium text-foreground truncate">${role.name()}</span>
                            @if(role.description() != null)
                                <span class="text-xs text-muted-foreground truncate">${role.description()}</span>
                            @endif
                        </div>
                        <form method="post"
                              action="${groupBaseUrl}/roles/${role.id().toString()}/delete"
                              hx-delete="${groupBaseUrl}/roles/${role.id().toString()}"
                              hx-target="#group-roles-section"
                              hx-swap="outerHTML"
                              hx-disinherit="hx-target hx-swap"
                              class="shrink-0">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <input type="hidden" name="roleQ" value="${roleSearchQuery}">
                            <input type="hidden" name="rolePage" value="${rolePage.page()}">
                            <input type="hidden" name="roleSize" value="${rolePage.pageSize()}">
                            <button type="submit" class="btn" data-variant="ghost">
                                ${localizer.localize("admin.groups.detail.roles.removeAction")}
                            </button>
                        </form>
                    </div>
                @endfor
            </div>

            <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <p class="text-xs text-muted-foreground tabular-nums">
                    ${localizer.localize("admin.groups.pagination.summary", rolePage.page() + 1, Math.max(rolePage.totalPages(), 1), rolePage.totalItems())}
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
        </div>
    @endif

    <div class="space-y-3 border-t pt-4">
        <div class="space-y-1">
            <label for="group-role-candidate-search" class="text-sm font-medium text-foreground">
                ${localizer.localize("admin.groups.detail.roles.assignTitle")}
            </label>
            <input id="group-role-candidate-search"
                   type="search"
                   name="q"
                   autocomplete="off"
                   placeholder="${localizer.text("admin.groups.detail.roles.candidatePlaceholder")}"
                   hx-get="${groupBaseUrl}/roles/candidates?rolePage=${rolePage.page()}&roleSize=${rolePage.pageSize()}${detailRoleQueryParam}"
                   hx-trigger="input changed delay:250ms, search, focus once"
                   hx-target="#group-role-candidates"
                   hx-swap="innerHTML"
                   hx-disinherit="hx-target hx-swap"
                   class="input w-full sm:max-w-sm">
        </div>
        <div id="group-role-candidates" aria-live="polite"></div>
    </div>
</section>
