@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.resourceserver.application.ResourceServerPage
@import com.yigitucun.warden.resourceserver.application.ResourceServerSummary
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param ResourceServerPage apiPage
@param String searchQuery = ""
@param String formName = ""
@param String formIdentifier = ""
@param String formDescription = ""
@param String formTtl = ""
@param boolean openCreateModal = false
@param String createErrorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.apis.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.apis.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.apis.description", realm.name())}</p>
                </div>
                <button type="button"
                        class="btn shrink-0 self-start sm:self-auto"
                        data-variant="primary"
                        data-dialog-open="create-api-dialog">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.apis.action.create")}</span>
                </button>
            </div>

            @if(apiPage.items().isEmpty() && searchQuery.isEmpty())
                @template.components.empty_state(
                    iconName = "server",
                    title = localizer.text("admin.apis.empty.title"),
                    description = localizer.text("admin.apis.empty.description"),
                    action = @`
                        <button type="button" class="btn" data-variant="outline" data-dialog-open="create-api-dialog">
                            @template.tag.icon(name = "plus", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.apis.action.create")}</span>
                        </button>
                    `
                )
            @else
                <div class="space-y-4">
                    <form method="get"
                          action="/admin/realms/${realm.name()}/apis"
                          hx-indicator="#apis-search-spinner, #apis-list-content"
                          class="warden-table-toolbar">
                        <input type="hidden" name="size" value="${apiPage.pageSize()}">
                        <label for="apis-search" class="sr-only">${localizer.localize("admin.apis.filter.placeholder")}</label>
                        <div class="input-group w-full sm:max-w-sm">
                            <input id="apis-search"
                                   type="search"
                                   name="q"
                                   value="${searchQuery}"
                                   placeholder="${localizer.text("admin.apis.filter.placeholder")}">
                            <span id="apis-search-spinner"
                                  data-align="inline-end"
                                  class="warden-search-spinner text-muted-foreground"
                                  aria-hidden="true">
                                @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                            </span>
                        </div>
                        <div class="flex items-center gap-2">
                            <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.apis.filter.apply")}</button>
                            @if(!searchQuery.isEmpty())
                                <a href="/admin/realms/${realm.name()}/apis?size=${apiPage.pageSize()}" class="btn" data-variant="ghost">
                                    ${localizer.localize("admin.apis.filter.clear")}
                                </a>
                            @endif
                        </div>
                    </form>

                    <div id="apis-list-content" class="warden-search-target">
                    @if(apiPage.items().isEmpty())
                        @template.components.empty_state(
                            iconName = "server",
                            title = localizer.text("admin.apis.emptySearch.title"),
                            description = localizer.text("admin.apis.emptySearch.description", searchQuery)
                        )
                    @else
                        <div class="warden-table-card">
                            <div class="table-container" tabindex="0">
                                <table class="table">
                                    <thead>
                                        <tr>
                                            <th scope="col" class="text-left">${localizer.localize("admin.apis.table.name")}</th>
                                            <th scope="col" class="text-left">${localizer.localize("admin.apis.table.identifier")}</th>
                                            <th scope="col" class="text-right">${localizer.localize("admin.apis.table.scopes")}</th>
                                            <th scope="col" class="text-left">${localizer.localize("admin.apis.table.status")}</th>
                                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        @for(ResourceServerSummary summary : apiPage.items())
                                            @template.pages.admin.apis.row(
                                                localizer = localizer,
                                                layout = layout,
                                                realm = realm,
                                                resourceServer = summary.resourceServer(),
                                                scopeCount = summary.scopeCount()
                                            )
                                        @endfor
                                    </tbody>
                                </table>
                            </div>

                            <div class="warden-table-footer">
                                <p class="text-xs text-muted-foreground tabular-nums">
                                    ${localizer.localize("admin.apis.pagination.summary", apiPage.page() + 1, Math.max(apiPage.totalPages(), 1), apiPage.totalItems())}
                                </p>
                                <div class="flex items-center gap-2">
                                    @if(apiPage.hasPrevious())
                                        <a href="/admin/realms/${realm.name()}/apis?page=${apiPage.page() - 1}&size=${apiPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                                           class="btn"
                                           data-variant="outline">
                                            ${localizer.localize("common.previous")}
                                        </a>
                                    @else
                                        <button type="button" class="btn" data-variant="outline" disabled>
                                            ${localizer.localize("common.previous")}
                                        </button>
                                    @endif
                                    @if(apiPage.hasNext())
                                        <a href="/admin/realms/${realm.name()}/apis?page=${apiPage.page() + 1}&size=${apiPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                                           class="btn"
                                           data-variant="outline">
                                            ${localizer.localize("common.next")}
                                        </a>
                                    @else
                                        <button type="button" class="btn" data-variant="outline" disabled>
                                            ${localizer.localize("common.next")}
                                        </button>
                                    @endif
                                </div>
                            </div>
                        </div>
                    @endif
                    </div>
                </div>
            @endif

            <dialog id="create-api-dialog"
                    class="dialog"
                    aria-labelledby="create-api-dialog-title"
                    aria-describedby="create-api-dialog-desc"
                    data-auto-open-dialog="${openCreateModal ? "true" : null}"
                    data-reset-on-close="true">
                <div class="sm:max-w-lg">
                    <header>
                        <h2 id="create-api-dialog-title">${localizer.localize("admin.apis.createModal.title")}</h2>
                        <p id="create-api-dialog-desc">${localizer.localize("admin.apis.createModal.description")}</p>
                    </header>
                    <section class="overflow-y-auto">
                        <form id="create-api-form" method="post" action="/admin/realms/${realm.name()}/apis" class="space-y-4">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                            @if(createErrorMessage != null)
                                <div role="alert" class="alert" data-variant="destructive" data-dialog-error="true">
                                    @template.tag.icon(name = "alert-circle")
                                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                                    <section>${createErrorMessage}</section>
                                </div>
                            @endif

                            <div class="field gap-2">
                                <label for="api-create-name" class="label">${localizer.localize("admin.apis.field.name")}</label>
                                <input id="api-create-name"
                                       name="name"
                                       type="text"
                                       maxlength="120"
                                       required
                                       value="${formName}"
                                       placeholder="${localizer.text("admin.apis.field.namePlaceholder")}"
                                       class="input w-full">
                            </div>

                            <div class="field gap-2">
                                <label for="api-create-identifier" class="label">${localizer.localize("admin.apis.field.identifier")}</label>
                                <input id="api-create-identifier"
                                       name="identifier"
                                       type="text"
                                       maxlength="255"
                                       required
                                       value="${formIdentifier}"
                                       placeholder="${localizer.text("admin.apis.field.identifierPlaceholder")}"
                                       class="input w-full font-mono text-xs">
                                <p class="text-xs text-muted-foreground">${localizer.localize("admin.apis.field.identifierHelp")}</p>
                            </div>

                            <div class="field gap-2">
                                <label for="api-create-description" class="label">${localizer.localize("admin.apis.field.description")}</label>
                                <textarea id="api-create-description"
                                          name="description"
                                          rows="2"
                                          maxlength="255"
                                          placeholder="${localizer.text("admin.apis.field.descriptionPlaceholder")}"
                                          class="textarea w-full">${formDescription}</textarea>
                            </div>

                            <div class="field gap-2">
                                <label for="api-create-ttl" class="label">${localizer.localize("admin.apis.field.ttl")}</label>
                                <input id="api-create-ttl"
                                       name="accessTokenTtlSeconds"
                                       type="number"
                                       min="1"
                                       max="2592000"
                                       value="${formTtl}"
                                       placeholder="900"
                                       data-duration-seconds-input="api-create-ttl-help"
                                       class="input w-full tabular-nums">
                                <p id="api-create-ttl-help" class="text-xs text-muted-foreground">${localizer.localize("admin.apis.field.ttlHelp")}</p>
                            </div>

                            <label class="flex items-start gap-2.5 text-sm text-foreground">
                                <input type="checkbox" class="input shrink-0 mt-0.5" name="enabled" value="true" checked>
                                <span>
                                    <span class="block font-medium">${localizer.localize("admin.apis.field.enabled")}</span>
                                    <span class="block text-xs text-muted-foreground">${localizer.localize("admin.apis.field.enabledHelp")}</span>
                                </span>
                            </label>
                        </form>
                    </section>
                    <footer>
                        <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                        <button type="submit" form="create-api-form" class="btn" data-variant="primary">${localizer.localize("admin.apis.action.create")}</button>
                    </footer>
                    <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-dialog-close>
                        @template.tag.icon(name = "close")
                    </button>
                </div>
            </dialog>
        </div>
    `
)
