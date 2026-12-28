@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminClientForm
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
@param AdminClientForm createForm = AdminClientForm.modalDefaults()
@param String createErrorMessage = null
@param boolean openCreateModal = false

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
                <button type="button"
                        class="btn shrink-0 self-start sm:self-auto"
                        data-variant="primary"
                        data-dialog-open="create-client-dialog">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.clients.action.create")}</span>
                </button>
            </div>

            @if(clientPage.items().isEmpty() && searchQuery.isEmpty())
                @template.components.empty_state(
                    iconName = "clients",
                    title = localizer.text("admin.clients.empty.title"),
                    description = localizer.text("admin.clients.empty.description"),
                    action = @`
                        <button type="button"
                                class="btn"
                                data-variant="outline"
                                data-dialog-open="create-client-dialog">
                            @template.tag.icon(name = "plus", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.clients.action.create")}</span>
                        </button>
                    `
                )
            @else
                <div class="space-y-4">
                    <form method="get"
                          action="/admin/realms/${realm.name()}/clients"
                          hx-indicator="#clients-search-spinner, #clients-list-content"
                          class="warden-table-toolbar">
                        <input type="hidden" name="size" value="${clientPage.pageSize()}">
                        <label for="clients-search" class="sr-only">${localizer.localize("admin.clients.filter.placeholder")}</label>
                        <div class="input-group w-full sm:max-w-sm">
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
                        @template.components.empty_state(
                            iconName = "clients",
                            title = localizer.text("admin.clients.emptySearch.title"),
                            description = localizer.text("admin.clients.emptySearch.description", searchQuery)
                        )
                    @else
                        <div class="warden-table-card">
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

                            <div class="warden-table-footer">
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
                        </div>
                    @endif
                    </div>
                </div>
            @endif

            <dialog id="create-client-dialog"
                    class="dialog"
                    aria-labelledby="create-client-dialog-title"
                    aria-describedby="create-client-dialog-desc"
                    data-reset-on-close="true"
                    data-reset-form-on-close="true"
                    data-auto-open-dialog="${openCreateModal ? "true" : null}">
                <div class="sm:max-w-2xl min-w-0">
                    <header>
                        <h2 id="create-client-dialog-title">${localizer.localize("admin.clients.createModal.title")}</h2>
                        <p id="create-client-dialog-desc">${localizer.localize("admin.clients.createModal.description", realm.name())}</p>
                    </header>
                    <section class="overflow-y-auto min-w-0">
                        @template.pages.admin.clients.createModalForm(
                            localizer = localizer,
                            layout = layout,
                            realm = realm,
                            form = createForm,
                            createErrorMessage = createErrorMessage
                        )
                    </section>
                    <footer>
                        <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                        <button type="submit" form="create-client-modal-form" class="btn" data-variant="primary">${localizer.localize("common.create")}</button>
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
        </div>
    `
)
