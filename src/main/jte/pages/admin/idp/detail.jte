@import com.yigitucun.warden.admin.web.AdminIdentityProviderForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param IdentityProvider provider
@param AdminIdentityProviderForm form
@param String callbackUrl
@param String editErrorMessage = null
@param String editStatusMessage = null
@param String statusUpdateMessage = null
@param String deleteErrorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = provider.displayName(),
    content = @`
        <div class="max-w-4xl mx-auto space-y-6">
            <div class="space-y-2">
                <a href="/admin/realms/${realm.name()}/identity-providers" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.idp.action.backToList")}</span>
                </a>
                <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                    <div class="flex items-start gap-3.5 min-w-0">
                        <div class="size-10 rounded-lg border bg-card flex items-center justify-center shrink-0">
                            @template.tag.icon(name = provider.providerType().iconName(), className = "size-5 shrink-0")
                        </div>
                        <div class="space-y-1 min-w-0">
                            <div class="flex flex-wrap items-center gap-2">
                                <h1 class="text-2xl font-semibold tracking-tight break-words">${provider.displayName()}</h1>
                                <span class="badge font-mono" data-variant="secondary">${provider.alias()}</span>
                            </div>
                            <p class="text-sm text-muted-foreground">${localizer.localize("admin.idp.detail.description")}</p>
                        </div>
                    </div>
                    <div class="flex items-center gap-2 shrink-0 sm:pt-1">
                        <span class="badge font-mono" data-variant="secondary">${provider.protocol().name()}</span>
                        @if(provider.enabled())
                            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                        @else
                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                        @endif
                    </div>
                </div>
            </div>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.idp.detail.callback.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.idp.detail.callback.description", provider.providerType().defaultDisplayName())}</p>
                </div>

                <div class="space-y-2">
                    <label for="idp-callback-url" class="label">${localizer.localize("admin.idp.field.callbackUrl")}</label>
                    <div class="flex items-center gap-1.5">
                        <input id="idp-callback-url"
                               type="text"
                               readonly
                               value="${callbackUrl}"
                               class="input w-full font-mono text-xs bg-muted/40">
                        <button type="button"
                                class="btn shrink-0"
                                data-variant="outline"
                                data-size="icon"
                                data-copy-value="${callbackUrl}"
                                data-copied-label="${localizer.text("common.copied")}"
                                aria-label="${localizer.text("common.copy")} ${localizer.text("admin.idp.field.callbackUrl")}"
                                title="${localizer.text("common.copy")}">
                            @template.tag.icon(name = "copy")
                        </button>
                    </div>
                </div>

                <dl class="grid gap-4 sm:grid-cols-2 pt-2 border-t">
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.createdAt")}</dt>
                        <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(provider.createdAt())}</dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.updatedAt")}</dt>
                        <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(provider.updatedAt())}</dd>
                    </div>
                </dl>
            </section>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.idp.detail.settings.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.idp.detail.settings.description")}</p>
                </div>
                @template.pages.admin.idp.editForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    provider = provider,
                    form = form,
                    editErrorMessage = editErrorMessage,
                    editStatusMessage = editStatusMessage
                )
            </section>

            @template.pages.admin.idp.statusSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                provider = provider,
                statusUpdateMessage = statusUpdateMessage
            )

            @template.pages.admin.idp.dangerSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                provider = provider,
                deleteErrorMessage = deleteErrorMessage
            )
        </div>
    `
)
