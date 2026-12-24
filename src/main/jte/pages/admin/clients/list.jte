@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.application.OAuth2ClientPage
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2ClientPage clientPage
@param String searchQuery = ""

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.clients.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.clients.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.description", realm.name())}</p>
                </div>
                <a href="/admin/realms/${realm.name()}/clients/new" class="btn shrink-0 self-start sm:self-auto" data-variant="primary">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.clients.action.create")}</span>
                </a>
            </div>

            @if(clientPage.items().isEmpty() && searchQuery.isEmpty())
                @template.components.empty_state(
                    iconName = "clients",
                    title = localizer.text("admin.clients.empty.title"),
                    description = localizer.text("admin.clients.empty.description"),
                    action = @`
                        <a href="/admin/realms/${realm.name()}/clients/new" class="btn" data-variant="outline">
                            @template.tag.icon(name = "plus", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.clients.action.create")}</span>
                        </a>
                    `
                )
            @else
                <div class="rounded-xl border bg-card overflow-hidden">
                    <form method="get"
                          action="/admin/realms/${realm.name()}/clients"
                          hx-indicator="#clients-search-spinner, #clients-list-content"
                          class="border-b px-4 py-3 flex flex-col gap-2 sm:flex-row sm:items-center">
                        <input type="hidden" name="size" value="${clientPage.pageSize()}">
                        <label for="clients-search" class="sr-only">${localizer.localize("admin.clients.filter.placeholder")}</label>
                        <div class="input-group input w-full sm:max-w-sm gap-1.5">
                            <input id="clients-search"
                                   type="search"
                                   name="q"
                                   value="${searchQuery}"
                                   placeholder="${localizer.text("admin.clients.filter.placeholder")}">
                            <span id="clients-search-spinner"
                                  data-align="inline-end"
                                  class="warden-search-spinner text-muted-foreground"
                                  aria-hidden="true">
                                @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                            </span>
                        </div>
                        <div class="flex items-center gap-2">
                            <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.clients.filter.apply")}</button>
                            @if(!searchQuery.isEmpty())
                                <a href="/admin/realms/${realm.name()}/clients?size=${clientPage.pageSize()}" class="btn" data-variant="ghost">
                                    ${localizer.localize("admin.clients.filter.clear")}
                                </a>
                            @endif
                        </div>
                    </form>

                    <div id="clients-list-content" class="warden-search-target">
                    @if(clientPage.items().isEmpty())
                        <div class="p-6">
                            @template.components.empty_state(
                                iconName = "clients",
                                title = localizer.text("admin.clients.emptySearch.title"),
                                description = localizer.text("admin.clients.emptySearch.description", searchQuery),
                                bordered = false
                            )
                        </div>
                    @else
                        <div class="table-container" tabindex="0">
                            <table class="table">
                                <thead>
                                    <tr>
                                        <th scope="col" class="text-left">${localizer.localize("admin.clients.table.client")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.clients.table.type")}</th>
                                        <th scope="col" class="text-left hidden lg:table-cell">${localizer.localize("admin.clients.table.grants")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.clients.table.status")}</th>
                                        <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.clients.table.createdAt")}</th>
                                        <th scope="col" class="text-right">${localizer.localize("admin.clients.table.actions")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @for(OAuth2Client client : clientPage.items())
                                        @template.pages.admin.clients.row(
                                            localizer = localizer,
                                            layout = layout,
                                            realm = realm,
                                            client = client
                                        )
                                    @endfor
                                </tbody>
                            </table>
                        </div>

                        <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                            <p class="text-xs text-muted-foreground tabular-nums">
                                ${localizer.localize("admin.clients.pagination.summary", clientPage.page() + 1, Math.max(clientPage.totalPages(), 1), clientPage.totalItems())}
                            </p>
                            <div class="flex items-center gap-2">
                                @if(clientPage.hasPrevious())
                                    <a href="/admin/realms/${realm.name()}/clients?page=${clientPage.page() - 1}&size=${clientPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                                       class="btn"
                                       data-variant="outline">
                                        ${localizer.localize("admin.clients.pagination.previous")}
                                    </a>
                                @else
                                    <button type="button" class="btn" data-variant="outline" disabled>
                                        ${localizer.localize("admin.clients.pagination.previous")}
                                    </button>
                                @endif
                                @if(clientPage.hasNext())
                                    <a href="/admin/realms/${realm.name()}/clients?page=${clientPage.page() + 1}&size=${clientPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                                       class="btn"
                                       data-variant="outline">
                                        ${localizer.localize("admin.clients.pagination.next")}
                                    </a>
                                @else
                                    <button type="button" class="btn" data-variant="outline" disabled>
                                        ${localizer.localize("admin.clients.pagination.next")}
                                    </button>
                                @endif
                            </div>
                        </div>
                    @endif
                    </div>
                </div>
            @endif
        </div>
    `
)
