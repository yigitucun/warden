@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.application.RolePage
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RolePage rolePage
@param String searchQuery = ""
@param String statusMessage = null
@param String errorMessage = null

<div id="roles-section" class="space-y-4">
    @if(errorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${errorMessage}</section>
        </div>
    @endif

    @if(rolePage.items().isEmpty() && searchQuery.isEmpty())
        @template.components.empty_state(
            iconName = "shield",
            title = localizer.text("admin.roles.empty.title"),
            description = localizer.text("admin.roles.empty.description"),
            action = @`
                <a href="/admin/realms/${realm.name()}/roles/new" class="btn" data-variant="outline">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.roles.action.create")}</span>
                </a>
            `
        )
    @else
        <form method="get"
              action="/admin/realms/${realm.name()}/roles"
              hx-indicator="#roles-search-spinner, #roles-list-content"
              class="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input type="hidden" name="size" value="${rolePage.pageSize()}">
            <label for="roles-search" class="sr-only">${localizer.localize("admin.roles.filter.placeholder")}</label>
            <div class="input-group input w-full sm:max-w-sm gap-1.5">
                <input id="roles-search"
                       type="search"
                       name="q"
                       value="${searchQuery}"
                       placeholder="${localizer.text("admin.roles.filter.placeholder")}">
                <span id="roles-search-spinner"
                      data-align="inline-end"
                      class="warden-search-spinner text-muted-foreground"
                      aria-hidden="true">
                    @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                </span>
            </div>
            <div class="flex items-center gap-2">
                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.roles.filter.apply")}</button>
                @if(!searchQuery.isEmpty())
                    <a href="/admin/realms/${realm.name()}/roles?size=${rolePage.pageSize()}" class="btn" data-variant="ghost">
                        ${localizer.localize("admin.roles.filter.clear")}
                    </a>
                @endif
            </div>
        </form>

        <div id="roles-list-content" class="warden-search-target">
        @if(rolePage.items().isEmpty())
            @template.components.empty_state(
                iconName = "shield",
                title = localizer.text("admin.roles.emptySearch.title"),
                description = localizer.text("admin.roles.emptySearch.description", searchQuery)
            )
        @else
            <div class="rounded-xl border bg-card overflow-hidden">
                <div class="table-container" tabindex="0">
                    <table class="table">
                        <thead>
                            <tr>
                                <th scope="col" class="text-left">${localizer.localize("admin.roles.table.role")}</th>
                                <th scope="col" class="text-left">${localizer.localize("admin.roles.table.description")}</th>
                                <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.roles.table.createdAt")}</th>
                                <th scope="col" class="text-right">${localizer.localize("admin.roles.table.actions")}</th>
                            </tr>
                        </thead>
                        <tbody>
                            @for(Role role : rolePage.items())
                                @template.pages.admin.roles.row(
                                    localizer = localizer,
                                    layout = layout,
                                    realm = realm,
                                    role = role,
                                    searchQuery = searchQuery,
                                    page = rolePage.page(),
                                    pageSize = rolePage.pageSize()
                                )
                            @endfor
                        </tbody>
                    </table>
                </div>

                <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <p class="text-xs text-muted-foreground tabular-nums">
                        ${localizer.localize("admin.roles.pagination.summary", rolePage.page() + 1, Math.max(rolePage.totalPages(), 1), rolePage.totalItems())}
                    </p>
                    <div class="flex items-center gap-2">
                        @if(rolePage.hasPrevious())
                            <a href="/admin/realms/${realm.name()}/roles?page=${rolePage.page() - 1}&size=${rolePage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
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
                            <a href="/admin/realms/${realm.name()}/roles?page=${rolePage.page() + 1}&size=${rolePage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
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
            </div>
        @endif
        </div>
    @endif
</div>
