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
@param String formName = ""
@param String formDescription = ""
@param String formTtl = ""
@param boolean formEnabled = true
@param String editErrorMessage = null
@param boolean openAddScopeModal = false
@param String scopeFormName = ""
@param String scopeFormDescription = ""
@param String scopeErrorMessage = null

!{String baseUrl = "/admin/realms/" + realm.name() + "/apis/" + resourceServer.id().toString();}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = resourceServer.name(),
    content = @`
        <div class="max-w-5xl mx-auto space-y-6">
            <div class="space-y-3">
                <a href="/admin/realms/${realm.name()}/apis" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.apis.action.backToList")}</span>
                </a>
                <div class="space-y-1.5">
                    <div class="flex flex-wrap items-center gap-2">
                        <h1 class="text-2xl font-semibold tracking-tight break-words">${resourceServer.name()}</h1>
                        @if(resourceServer.enabled())
                            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                        @else
                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                        @endif
                    </div>
                    <div class="flex items-center gap-1.5 min-w-0 max-w-full">
                        <code class="badge font-mono text-xs inline-block max-w-full min-w-0 truncate text-left" data-variant="secondary" title="${resourceServer.identifier()}">${resourceServer.identifier()}</code>
                        <button type="button"
                                class="btn shrink-0"
                                data-variant="ghost"
                                data-size="icon-sm"
                                data-copy-value="${resourceServer.identifier()}"
                                data-copied-label="${localizer.text("common.copied")}"
                                aria-label="${localizer.text("common.copy")} ${resourceServer.identifier()}"
                                title="${localizer.text("common.copy")}">
                            @template.tag.icon(name = "copy", className = "size-3.5 shrink-0")
                        </button>
                    </div>
                </div>
            </div>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.apis.detail.settings.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.apis.detail.settings.description")}</p>
                </div>

                <form method="post" action="${baseUrl}" class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                    @if(editErrorMessage != null)
                        <div role="alert" class="alert" data-variant="destructive">
                            @template.tag.icon(name = "alert-circle")
                            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                            <section>${editErrorMessage}</section>
                        </div>
                    @endif

                    <div class="grid gap-4 md:grid-cols-2">
                        <div class="field gap-2">
                            <label for="api-edit-name" class="label">${localizer.localize("admin.apis.field.name")}</label>
                            <input id="api-edit-name"
                                   name="name"
                                   type="text"
                                   maxlength="120"
                                   required
                                   value="${formName}"
                                   class="input w-full">
                        </div>

                        <div class="field gap-2">
                            <label for="api-edit-identifier" class="label">${localizer.localize("admin.apis.field.identifier")}</label>
                            <div class="flex items-center gap-2">
                                <input id="api-edit-identifier"
                                       type="text"
                                       readonly
                                       value="${resourceServer.identifier()}"
                                       class="input w-full font-mono text-xs bg-muted/50 text-muted-foreground">
                                <button type="button"
                                        class="btn shrink-0"
                                        data-variant="outline"
                                        data-size="icon-sm"
                                        data-copy-value="${resourceServer.identifier()}"
                                        data-copied-label="${localizer.text("common.copied")}"
                                        aria-label="${localizer.text("common.copy")}"
                                        title="${localizer.text("common.copy")}">
                                    @template.tag.icon(name = "copy", className = "size-4 shrink-0")
                                </button>
                            </div>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.apis.field.identifierImmutable")}</p>
                        </div>
                    </div>

                    <div class="field gap-2">
                        <label for="api-edit-description" class="label">${localizer.localize("admin.apis.field.description")}</label>
                        <textarea id="api-edit-description"
                                  name="description"
                                  rows="2"
                                  maxlength="255"
                                  class="textarea w-full">${formDescription}</textarea>
                    </div>

                    <div class="field gap-2 max-w-sm">
                        <label for="api-edit-ttl" class="label">${localizer.localize("admin.apis.field.ttl")}</label>
                        <input id="api-edit-ttl"
                               name="accessTokenTtlSeconds"
                               type="number"
                               min="1"
                               max="2592000"
                               value="${formTtl}"
                               placeholder="900"
                               data-duration-seconds-input="api-edit-ttl-help"
                               class="input w-full tabular-nums">
                        <p id="api-edit-ttl-help" class="text-xs text-muted-foreground">${localizer.localize("admin.apis.field.ttlHelp")}</p>
                    </div>

                    <label class="flex items-start gap-2.5 text-sm text-foreground">
                        <input type="checkbox" class="input shrink-0 mt-0.5" name="enabled" value="true" checked="${formEnabled}">
                        <span>
                            <span class="block font-medium">${localizer.localize("admin.apis.field.enabled")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.apis.field.enabledHelp")}</span>
                        </span>
                    </label>

                    <div class="flex items-center justify-end pt-2">
                        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
                    </div>
                </form>
            </section>

            @template.pages.admin.apis.scopesSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                resourceServer = resourceServer,
                scopes = scopes,
                openAddScopeModal = openAddScopeModal,
                scopeFormName = scopeFormName,
                scopeFormDescription = scopeFormDescription,
                scopeErrorMessage = scopeErrorMessage
            )

            <section class="rounded-xl border border-destructive/50 bg-card p-5 sm:p-6 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h2 class="text-base font-semibold tracking-tight text-destructive">${localizer.localize("admin.apis.danger.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.apis.danger.description")}</p>
                </div>
                <form method="post" action="${baseUrl}/delete" class="shrink-0">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="button"
                            class="btn"
                            data-variant="destructive"
                            data-confirm-submit="true"
                            data-confirm-title="${localizer.text("admin.apis.danger.title")}"
                            data-confirm-message="${localizer.text("admin.apis.danger.confirm", resourceServer.identifier())}"
                            data-confirm-action="${localizer.text("common.delete")}">
                        @template.tag.icon(name = "trash", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.apis.action.delete")}</span>
                    </button>
                </form>
            </section>
        </div>
    `
)
