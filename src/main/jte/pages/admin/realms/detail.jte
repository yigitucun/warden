@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String displayName
@param String editErrorMessage = null
@param String editStatusMessage = null
@param String statusErrorMessage = null
@param String statusUpdateMessage = null
@param String deleteErrorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = realm.displayName() != null ? realm.displayName() : realm.name(),
    content = @`
        <div class="space-y-6">
            <div>
                <a href="/admin/realms" class="btn" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left")
                    <span>${localizer.localize("admin.realms.action.backToList")}</span>
                </a>
            </div>

            <div class="flex items-center justify-between gap-4">
                <div class="space-y-1">
                    <div class="flex items-center gap-2">
                        <h1 class="text-2xl font-semibold tracking-tight">
                            ${realm.displayName() != null ? realm.displayName() : realm.name()}
                        </h1>
                        @if(realm.isMaster())
                            <span class="badge" data-variant="secondary">
                                @template.tag.icon(name = "lock")
                                <span>${localizer.localize("admin.realms.badge.master")}</span>
                            </span>
                        @endif
                    </div>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.realms.detail.description")}</p>
                </div>
            </div>

            <section class="rounded-xl border border-border bg-card p-6 space-y-4">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.realms.detail.metadata.title")}</h2>
                <dl class="grid gap-4 sm:grid-cols-2">
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.realms.field.name")}</dt>
                        <dd class="flex items-center gap-2">
                            <span class="font-mono text-xs text-foreground">${realm.name()}</span>
                            <button type="button"
                                    class="btn"
                                    data-variant="ghost"
                                    data-size="icon-sm"
                                    data-copy-value="${realm.name()}"
                                    aria-label="${localizer.text("common.copy")}"
                                    title="${localizer.text("common.copy")}"
                                    onclick="navigator.clipboard?.writeText(this.dataset.copyValue)">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.realms.field.id")}</dt>
                        <dd class="flex items-center gap-2">
                            <span class="font-mono text-xs text-foreground">${realm.id().toString()}</span>
                            <button type="button"
                                    class="btn"
                                    data-variant="ghost"
                                    data-size="icon-sm"
                                    data-copy-value="${realm.id().toString()}"
                                    aria-label="${localizer.text("common.copy")}"
                                    title="${localizer.text("common.copy")}"
                                    onclick="navigator.clipboard?.writeText(this.dataset.copyValue)">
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

            <section class="rounded-xl border border-border bg-card p-6 space-y-4">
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
        </div>
    `
)
