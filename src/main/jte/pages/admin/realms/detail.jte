@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String displayName
@param String editErrorMessage = null
@param String editStatusMessage = null
@param String policyErrorMessage = null
@param String policyStatusMessage = null
@param String selfServiceStatusMessage = null
@param String selfServiceErrorMessage = null
@param boolean emailProviderEnabled = true
@param String statusErrorMessage = null
@param String statusUpdateMessage = null
@param String deleteErrorMessage = null
@param String importErrorMessage = null
@param String importStatusMessage = null
@param String selectedImportStrategy = "SKIP_EXISTING"

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = realm.displayName() != null ? realm.displayName() : realm.name(),
    content = @`
        <div class="max-w-4xl mx-auto space-y-6">
            <div class="space-y-2">
                <a href="/admin/realms" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.realms.action.backToList")}</span>
                </a>
                <div class="space-y-1">
                    <div class="flex flex-wrap items-center gap-2">
                        <h1 class="text-2xl font-semibold tracking-tight break-words">
                            ${realm.displayName() != null ? realm.displayName() : realm.name()}
                        </h1>
                        @if(realm.isMaster())
                            <span class="badge" data-variant="secondary">
                                @template.tag.icon(name = "lock", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.realms.badge.master")}</span>
                            </span>
                        @endif
                    </div>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.realms.detail.description")}</p>
                </div>
            </div>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.realms.detail.metadata.title")}</h2>
                <dl class="grid gap-4 lg:grid-cols-2">
                    <div class="space-y-1 min-w-0">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.realms.field.name")}</dt>
                        <dd class="flex items-center gap-1.5 min-w-0">
                            <span class="font-mono text-xs text-foreground break-all">${realm.name()}</span>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-xs"
                                    data-copy-value="${realm.name()}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.realms.field.name")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1 min-w-0">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.realms.field.id")}</dt>
                        <dd class="flex items-center gap-1.5 min-w-0">
                            <span class="font-mono text-xs text-foreground break-all">${realm.id().toString()}</span>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-xs"
                                    data-copy-value="${realm.id().toString()}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.realms.field.id")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.createdAt")}</dt>
                        <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(realm.createdAt())}</dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.updatedAt")}</dt>
                        <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(realm.updatedAt())}</dd>
                    </div>
                </dl>
            </section>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.realms.detail.general.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.realms.detail.general.description")}</p>
                </div>
                @template.pages.admin.realms.editForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    displayName = displayName,
                    editErrorMessage = editErrorMessage,
                    editStatusMessage = editStatusMessage
                )
            </section>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.realms.detail.security.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.realms.detail.security.description")}</p>
                </div>
                @template.pages.admin.realms.securityPolicyForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    policyErrorMessage = policyErrorMessage,
                    policyStatusMessage = policyStatusMessage
                )
            </section>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.realms.detail.selfService.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.realms.detail.selfService.description")}</p>
                </div>
                @template.pages.admin.realms.selfServiceForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    emailProviderEnabled = emailProviderEnabled,
                    selfServiceStatusMessage = selfServiceStatusMessage,
                    selfServiceErrorMessage = selfServiceErrorMessage
                )
            </section>

            @if(layout.canEditActiveRealm())
                @template.pages.admin.realms.exportImportSection(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    importErrorMessage = importErrorMessage,
                    importStatusMessage = importStatusMessage,
                    selectedImportStrategy = selectedImportStrategy
                )
            @endif

            @if(layout.canManageRealms())
                @template.pages.admin.realms.statusSection(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    statusErrorMessage = statusErrorMessage,
                    statusUpdateMessage = statusUpdateMessage
                )

                @template.pages.admin.realms.dangerSection(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    deleteErrorMessage = deleteErrorMessage
                )
            @endif
        </div>
    `
)
