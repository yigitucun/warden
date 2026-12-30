@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.application.UserPage
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param UserPage userPage
@param String searchQuery = ""
@param boolean smtpEnabled = false

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.users.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.users.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.description", realm.name())}</p>
                </div>
                <div class="flex flex-wrap items-center gap-2 shrink-0 self-start sm:self-auto">
                    @if(!layout.readOnly())
                        <a href="/admin/realms/${realm.name()}/users/import" class="btn" data-variant="outline">
                            @template.tag.icon(name = "upload", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.users.action.import")}</span>
                        </a>
                        <a href="/admin/realms/${realm.name()}/users/new" class="btn" data-variant="primary">
                            @template.tag.icon(name = "plus", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.users.action.create")}</span>
                        </a>
                    @endif
                </div>
            </div>

            <div class="space-y-4">
                <form method="get"
                      action="/admin/realms/${realm.name()}/users"
                      hx-indicator="#users-search-spinner, #users-list-content"
                      class="warden-table-toolbar">
                    <input type="hidden" name="size" value="${userPage.pageSize()}">
                    <label for="users-search" class="sr-only">${localizer.localize("admin.users.filter.placeholder")}</label>
                    <div class="input-group w-full sm:max-w-sm">
                        <input id="users-search"
                               type="search"
                               name="q"
                               value="${searchQuery}"
                               placeholder="${localizer.text("admin.users.filter.placeholder")}">
                        <span id="users-search-spinner"
                              data-align="inline-end"
                              class="warden-search-spinner text-muted-foreground"
                              aria-hidden="true">
                            @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                        </span>
                    </div>
                    <div class="flex items-center gap-2">
                        <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.users.filter.apply")}</button>
                        @if(!searchQuery.isEmpty())
                            <a href="/admin/realms/${realm.name()}/users?size=${userPage.pageSize()}" class="btn" data-variant="ghost">
                                ${localizer.localize("admin.users.filter.clear")}
                            </a>
                        @endif
                    </div>
                </form>

                <div id="users-list-content" class="warden-search-target">
                @if(userPage.items().isEmpty())
                    @template.components.empty_state(
                        iconName = "users",
                        title = localizer.text("admin.users.empty.title"),
                        description = localizer.text("admin.users.empty.description"),
                        action = @`
                            <a href="/admin/realms/${realm.name()}/users/new" class="btn" data-variant="outline">
                                @template.tag.icon(name = "plus", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.users.action.create")}</span>
                            </a>
                        `
                    )
                @else
                    <div class="warden-table-card">
                        <div class="table-container" tabindex="0">
                            <table class="table">
                                <thead>
                                    <tr>
                                        <th scope="col" class="text-left">${localizer.localize("admin.users.table.user")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.users.table.email")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.users.table.status")}</th>
                                        <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.users.table.createdAt")}</th>
                                        <th scope="col" class="text-right">${localizer.localize("admin.users.table.actions")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @for(User user : userPage.items())
                                        @template.pages.admin.users.row(
                                            localizer = localizer,
                                            layout = layout,
                                            realm = realm,
                                            user = user,
                                            smtpEnabled = smtpEnabled
                                        )
                                    @endfor
                                </tbody>
                            </table>
                        </div>

                        <div class="warden-table-footer">
                            <p class="text-xs text-muted-foreground tabular-nums">
                                ${localizer.localize("admin.users.pagination.summary", userPage.page() + 1, Math.max(userPage.totalPages(), 1), userPage.totalItems())}
                            </p>
                            <div class="flex items-center gap-2">
                                @if(userPage.hasPrevious())
                                    <a href="/admin/realms/${realm.name()}/users?page=${userPage.page() - 1}&size=${userPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                                       class="btn"
                                       data-variant="outline">
                                        ${localizer.localize("admin.users.pagination.previous")}
                                    </a>
                                @else
                                    <button type="button" class="btn" data-variant="outline" disabled>
                                        ${localizer.localize("admin.users.pagination.previous")}
                                    </button>
                                @endif
                                @if(userPage.hasNext())
                                    <a href="/admin/realms/${realm.name()}/users?page=${userPage.page() + 1}&size=${userPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                                       class="btn"
                                       data-variant="outline">
                                        ${localizer.localize("admin.users.pagination.next")}
                                    </a>
                                @else
                                    <button type="button" class="btn" data-variant="outline" disabled>
                                        ${localizer.localize("admin.users.pagination.next")}
                                    </button>
                                @endif
                            </div>
                        </div>
                    </div>
                @endif
                </div>
            </div>
        </div>
    `
)
