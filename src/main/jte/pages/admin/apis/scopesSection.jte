@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.resourceserver.domain.ResourceServer
@import com.yigitucun.warden.resourceserver.domain.ResourceServerScope
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param ResourceServer resourceServer
@param List<ResourceServerScope> scopes = List.of()
@param boolean openAddScopeModal = false
@param String scopeFormName = ""
@param String scopeFormDescription = ""
@param String scopeErrorMessage = null

!{String baseUrl = "/admin/realms/" + realm.name() + "/apis/" + resourceServer.id().toString();}

<section id="api-scopes-section" class="rounded-xl border bg-card overflow-hidden">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b px-5 py-4 sm:px-6">
        <div class="space-y-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.apis.scopes.title")}</h2>
                <span class="badge tabular-nums" data-variant="secondary">${scopes.size()}</span>
            </div>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.apis.scopes.description")}</p>
        </div>
        <button type="button"
                class="btn shrink-0 self-start sm:self-auto"
                data-variant="outline"
                data-dialog-open="add-scope-dialog">
            @template.tag.icon(name = "plus", dataIcon = "inline-start")
            <span>${localizer.localize("admin.apis.scopes.action.add")}</span>
        </button>
    </div>

    @if(scopes.isEmpty())
        <div class="p-6 text-sm text-muted-foreground">${localizer.localize("admin.apis.scopes.empty")}</div>
    @else
        <div class="table-container" tabindex="0">
            <table class="table">
                <thead>
                    <tr>
                        <th scope="col" class="text-left">${localizer.localize("admin.apis.scopes.table.name")}</th>
                        <th scope="col" class="text-left">${localizer.localize("admin.apis.scopes.table.description")}</th>
                        <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                    </tr>
                </thead>
                <tbody>
                    @for(ResourceServerScope scope : scopes)
                        <tr>
                            <td class="text-left align-middle whitespace-nowrap">
                                <code class="font-mono text-xs font-medium text-foreground">${scope.name()}</code>
                            </td>
                            <td class="text-left align-middle text-sm text-muted-foreground">
                                ${scope.description() != null && !scope.description().isBlank() ? scope.description() : "—"}
                            </td>
                            <td class="text-right align-middle whitespace-nowrap">
                                <form method="post"
                                      action="${baseUrl}/scopes/${scope.id().toString()}/delete"
                                      hx-delete="${baseUrl}/scopes/${scope.id().toString()}"
                                      hx-target="#api-scopes-section"
                                      hx-swap="outerHTML"
                                      hx-disinherit="hx-target hx-swap"
                                      hx-confirm="${localizer.text("admin.apis.scopes.delete.confirm", scope.name())}"
                                      class="inline-block">
                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                    <button type="submit"
                                            class="btn text-muted-foreground hover:text-destructive"
                                            data-variant="ghost"
                                            data-size="xs">
                                        @template.tag.icon(name = "trash", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                                        <span>${localizer.localize("common.delete")}</span>
                                    </button>
                                </form>
                            </td>
                        </tr>
                    @endfor
                </tbody>
            </table>
        </div>
    @endif

    <dialog id="add-scope-dialog"
            class="dialog"
            aria-labelledby="add-scope-dialog-title"
            aria-describedby="add-scope-dialog-desc"
            data-auto-open-dialog="${openAddScopeModal ? "true" : null}"
            data-reset-on-close="true">
        <div class="sm:max-w-md">
            <header>
                <h2 id="add-scope-dialog-title">${localizer.localize("admin.apis.scopes.addModal.title")}</h2>
                <p id="add-scope-dialog-desc">${localizer.localize("admin.apis.scopes.addModal.description")}</p>
            </header>
            <section>
                <form id="add-scope-form"
                      method="post"
                      action="${baseUrl}/scopes"
                      hx-post="${baseUrl}/scopes"
                      hx-target="#api-scopes-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                    @if(scopeErrorMessage != null)
                        <div role="alert" class="alert" data-variant="destructive" data-dialog-error="true">
                            @template.tag.icon(name = "alert-circle")
                            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                            <section>${scopeErrorMessage}</section>
                        </div>
                    @endif

                    <div class="field gap-2">
                        <label for="scope-name-input" class="label">${localizer.localize("admin.apis.scopes.field.name")}</label>
                        <input id="scope-name-input"
                               name="scopeName"
                               type="text"
                               maxlength="128"
                               required
                               value="${scopeFormName}"
                               placeholder="${localizer.text("admin.apis.scopes.field.namePlaceholder")}"
                               class="input w-full font-mono text-xs">
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.apis.scopes.field.nameHelp")}</p>
                    </div>

                    <div class="field gap-2">
                        <label for="scope-desc-input" class="label">${localizer.localize("admin.apis.scopes.field.description")}</label>
                        <input id="scope-desc-input"
                               name="scopeDescription"
                               type="text"
                               maxlength="255"
                               value="${scopeFormDescription}"
                               placeholder="${localizer.text("admin.apis.scopes.field.descriptionPlaceholder")}"
                               class="input w-full">
                    </div>
                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                <button type="submit" form="add-scope-form" class="btn" data-variant="primary">${localizer.localize("admin.apis.scopes.action.add")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-dialog-close>
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>
</section>
