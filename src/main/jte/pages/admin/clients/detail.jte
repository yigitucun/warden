@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param AdminClientForm form
@param String generatedClientSecret = null
@param String editErrorMessage = null
@param String editStatusMessage = null
@param String secretErrorMessage = null
@param String secretStatusMessage = null
@param String statusUpdateMessage = null
@param String deleteErrorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = client.clientName(),
    content = @`
        <div class="space-y-6">
            <div>
                <a href="/admin/realms/${realm.name()}/clients" class="btn" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left")
                    <span>${localizer.localize("admin.clients.action.backToList")}</span>
                </a>
            </div>

            <div class="flex items-center justify-between gap-4">
                <div class="space-y-1">
                    <div class="flex items-center gap-2">
                        <h1 class="text-2xl font-semibold tracking-tight">${client.clientName()}</h1>
                        @if(client.isPublic())
                            <span class="badge" data-variant="secondary">${localizer.localize("admin.clients.type.public")}</span>
                        @else
                            <span class="badge" data-variant="outline">${localizer.localize("admin.clients.type.confidential")}</span>
                        @endif
                    </div>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.detail.description")}</p>
                </div>
            </div>

            @if(!client.isPublic())
                @template.pages.admin.clients.secretSection(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    client = client,
                    generatedClientSecret = generatedClientSecret,
                    secretErrorMessage = secretErrorMessage,
                    secretStatusMessage = secretStatusMessage
                )
            @endif

            <section class="rounded-xl border border-border bg-card p-6 space-y-4">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.detail.metadata.title")}</h2>
                <dl class="grid gap-4 sm:grid-cols-2">
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.clients.field.clientId")}</dt>
                        <dd class="flex items-center gap-2">
                            <span class="font-mono text-xs text-foreground">${client.clientId()}</span>
                            <button type="button"
                                    class="btn"
                                    data-variant="ghost"
                                    data-size="icon-sm"
                                    data-copy-value="${client.clientId()}"
                                    aria-label="${localizer.text("common.copy")}"
                                    title="${localizer.text("common.copy")}"
                                    onclick="navigator.clipboard?.writeText(this.dataset.copyValue)">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.clients.field.id")}</dt>
                        <dd class="flex items-center gap-2">
                            <span class="font-mono text-xs text-foreground">${client.id().toString()}</span>
                            <button type="button"
                                    class="btn"
                                    data-variant="ghost"
                                    data-size="icon-sm"
                                    data-copy-value="${client.id().toString()}"
                                    aria-label="${localizer.text("common.copy")}"
                                    title="${localizer.text("common.copy")}"
                                    onclick="navigator.clipboard?.writeText(this.dataset.copyValue)">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.createdAt")}</dt>
                        <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(client.createdAt())}</dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.updatedAt")}</dt>
                        <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(client.updatedAt())}</dd>
                    </div>
                </dl>
            </section>

            <section class="rounded-xl border border-border bg-card p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.detail.settings.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.detail.settings.description")}</p>
                </div>
                @template.pages.admin.clients.editForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    client = client,
                    form = form,
                    editErrorMessage = editErrorMessage,
                    editStatusMessage = editStatusMessage
                )
            </section>

            @template.pages.admin.clients.statusSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                client = client,
                statusUpdateMessage = statusUpdateMessage
            )

            @template.pages.admin.clients.dangerSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                client = client,
                deleteErrorMessage = deleteErrorMessage
            )
        </div>
    `
)
