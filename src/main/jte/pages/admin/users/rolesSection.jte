@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import java.util.List
@import java.util.Map
@import java.util.UUID
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.application.InheritedUserRole
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.application.RolePage
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param RolePage rolePage
@param String roleSearchQuery = ""
@param List<InheritedUserRole> inheritedOnlyRoles = List.of()
@param Map<UUID, List<String>> inheritedSourcesByRoleId = Map.of()
@param String rolesErrorMessage = null
@param String rolesStatusMessage = null

!{String userBaseUrl = "/admin/realms/" + realm.name() + "/users/" + user.id().toString();}
!{String encodedRoleQuery = roleSearchQuery.isEmpty() ? "" : URLEncoder.encode(roleSearchQuery, StandardCharsets.UTF_8);}
!{String roleQueryParam = roleSearchQuery.isEmpty() ? "" : "&q=" + encodedRoleQuery;}
!{String detailRoleQueryParam = roleSearchQuery.isEmpty() ? "" : "&roleQ=" + encodedRoleQuery;}

<section id="user-roles-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.roles.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.roles.description")}</p>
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

    @if(rolePage.totalItems() > 0 || !inheritedOnlyRoles.isEmpty() || !roleSearchQuery.isEmpty())
        <form method="get"
              action="${userBaseUrl}/roles"
              hx-get="${userBaseUrl}/roles"
              hx-target="#user-roles-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input type="hidden" name="size" value="${rolePage.pageSize()}">
            <label for="user-roles-search" class="sr-only">${localizer.localize("admin.users.detail.roles.filterPlaceholder")}</label>
            <input id="user-roles-search"
                   type="search"
                   name="q"
                   value="${roleSearchQuery}"
                   placeholder="${localizer.text("admin.users.detail.roles.filterPlaceholder")}"
                   class="input w-full sm:max-w-sm">
            <div class="flex items-center gap-2">
                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.roles.filter.apply")}</button>
                @if(!roleSearchQuery.isEmpty())
                    <a href="${userBaseUrl}?tab=roles&roleSize=${rolePage.pageSize()}"
                       hx-get="${userBaseUrl}/roles?size=${rolePage.pageSize()}"
                       hx-target="#user-roles-section"
                       hx-swap="outerHTML"
                       hx-disinherit="hx-target hx-swap"
                       class="btn"
                       data-variant="ghost">
                        ${localizer.localize("admin.roles.filter.clear")}
                    </a>
                @endif
            </div>
        </form>
    @endif

    @if(rolePage.items().isEmpty() && inheritedOnlyRoles.isEmpty())
        @if(!roleSearchQuery.isEmpty())
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.roles.emptySearch", roleSearchQuery)}</p>
        @else
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.roles.empty")}</p>
        @endif
    @else
        <div class="rounded-lg border overflow-hidden">
            <div class="divide-y">
                @for(Role role : rolePage.items())
                    !{List<String> alsoInheritedFrom = inheritedSourcesByRoleId.getOrDefault(role.id(), List.of());}
                    <div class="flex items-center justify-between gap-4 px-4 py-2.5">
                        <div class="flex flex-col gap-1 min-w-0">
                            <div class="flex flex-wrap items-center gap-1.5">
                                <span class="font-mono text-xs font-medium text-foreground">${role.name()}</span>
                                <span class="badge" data-variant="outline">${localizer.localize("admin.users.detail.roles.badge.direct")}</span>
                                @for(String sourceGroup : alsoInheritedFrom)
                                    <span class="badge" data-variant="secondary">${localizer.localize("admin.users.detail.roles.badge.inheritedFrom", sourceGroup)}</span>
                                @endfor
                            </div>
                            @if(role.description() != null)
                                <span class="text-xs text-muted-foreground truncate">${role.description()}</span>
                            @endif
                        </div>
                        <form method="post"
                              action="${userBaseUrl}/roles/${role.id().toString()}/delete"
                              hx-delete="${userBaseUrl}/roles/${role.id().toString()}"
                              hx-target="#user-roles-section"
                              hx-swap="outerHTML"
                              hx-disinherit="hx-target hx-swap"
                              class="shrink-0">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <input type="hidden" name="roleQ" value="${roleSearchQuery}">
                            <input type="hidden" name="rolePage" value="${rolePage.page()}">
                            <input type="hidden" name="roleSize" value="${rolePage.pageSize()}">
                            <button type="submit" class="btn" data-variant="ghost">
                                ${localizer.localize("admin.users.detail.roles.removeAction")}
                            </button>
                        </form>
                    </div>
                @endfor
                @for(InheritedUserRole inherited : inheritedOnlyRoles)
                    <div class="flex items-center justify-between gap-4 px-4 py-2.5">
                        <div class="flex flex-col gap-1 min-w-0">
                            <div class="flex flex-wrap items-center gap-1.5">
                                <span class="font-mono text-xs font-medium text-foreground">${inherited.role().name()}</span>
                                @for(String sourceGroup : inherited.sourceGroupNames())
                                    <span class="badge" data-variant="secondary">${localizer.localize("admin.users.detail.roles.badge.inheritedFrom", sourceGroup)}</span>
                                @endfor
                            </div>
                            @if(inherited.role().description() != null)
                                <span class="text-xs text-muted-foreground truncate">${inherited.role().description()}</span>
                            @endif
                        </div>
                        <span class="text-xs text-muted-foreground shrink-0">${localizer.localize("admin.users.detail.roles.inheritedReadOnly")}</span>
                    </div>
                @endfor
            </div>

            @if(rolePage.totalItems() > 0)
                <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <p class="text-xs text-muted-foreground tabular-nums">
                        ${localizer.localize("admin.roles.pagination.summary", rolePage.page() + 1, Math.max(rolePage.totalPages(), 1), rolePage.totalItems())}
                    </p>
                    <div class="flex items-center gap-2">
                        @if(rolePage.hasPrevious())
                            <a href="${userBaseUrl}?tab=roles&rolePage=${rolePage.page() - 1}&roleSize=${rolePage.pageSize()}${detailRoleQueryParam}"
                               hx-get="${userBaseUrl}/roles?page=${rolePage.page() - 1}&size=${rolePage.pageSize()}${roleQueryParam}"
                               hx-target="#user-roles-section"
                               hx-swap="outerHTML"
                               hx-disinherit="hx-target hx-swap"
                               class="btn"
                               data-variant="outline">
                                ${localizer.localize("admin.roles.pagination.previous")}
                            </a>
                        @else
                            <button type="button" class="btn" data-variant="outline" disabled>
                                ${localizer.localize("admin.roles.pagination.previous")}
                            </button>
                        @endif
                        @if(rolePage.hasNext())
                            <a href="${userBaseUrl}?tab=roles&rolePage=${rolePage.page() + 1}&roleSize=${rolePage.pageSize()}${detailRoleQueryParam}"
                               hx-get="${userBaseUrl}/roles?page=${rolePage.page() + 1}&size=${rolePage.pageSize()}${roleQueryParam}"
                               hx-target="#user-roles-section"
                               hx-swap="outerHTML"
                               hx-disinherit="hx-target hx-swap"
                               class="btn"
                               data-variant="outline">
                                ${localizer.localize("admin.roles.pagination.next")}
                            </a>
                        @else
                            <button type="button" class="btn" data-variant="outline" disabled>
                                ${localizer.localize("admin.roles.pagination.next")}
                            </button>
                        @endif
                    </div>
                </div>
            @endif
        </div>
    @endif

    <div class="space-y-3 border-t pt-4">
        <div class="space-y-1">
            <label for="user-role-candidate-search" class="text-sm font-medium text-foreground">
                ${localizer.localize("admin.users.detail.roles.assignTitle")}
            </label>
            <input id="user-role-candidate-search"
                   type="search"
                   name="q"
                   autocomplete="off"
                   placeholder="${localizer.text("admin.users.detail.roles.candidatePlaceholder")}"
                   hx-get="${userBaseUrl}/roles/candidates?rolePage=${rolePage.page()}&roleSize=${rolePage.pageSize()}${detailRoleQueryParam}"
                   hx-trigger="input changed delay:250ms, search, focus once"
                   hx-target="#user-role-candidates"
                   hx-swap="innerHTML"
                   hx-disinherit="hx-target hx-swap"
                   class="input w-full sm:max-w-sm">
        </div>
        <div id="user-role-candidates" aria-live="polite"></div>
    </div>
</section>
