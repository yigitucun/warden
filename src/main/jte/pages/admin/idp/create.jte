@import com.yigitucun.warden.admin.web.AdminIdentityProviderForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProviderPreset
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param IdentityProviderPreset preset
@param AdminIdentityProviderForm form
@param String callbackUrl
@param String errorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.idp.create.title"),
    content = @`
        <div class="w-full max-w-5xl mx-auto space-y-6">
            <div class="space-y-2">
                <a href="/admin/realms/${realm.name()}/identity-providers/new" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.idp.catalog.backToCatalog")}</span>
                </a>
                <div class="flex items-start gap-3.5">
                    <div class="size-10 rounded-lg border bg-card flex items-center justify-center shrink-0">
                        @template.tag.icon(name = preset.iconName(), className = "size-5 shrink-0")
                    </div>
                    <div class="space-y-1 min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                            <h1 class="text-2xl font-semibold tracking-tight">${preset.defaultDisplayName()}</h1>
                            <span class="badge font-mono" data-variant="secondary">${preset.protocol().name()}</span>
                        </div>
                        <p class="text-sm text-muted-foreground">${localizer.localize(preset.descriptionKey())}</p>
                    </div>
                </div>
            </div>

            <div class="rounded-xl border bg-card p-5 sm:p-6">
                @template.pages.admin.idp.createForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    preset = preset,
                    form = form,
                    callbackUrl = callbackUrl,
                    errorMessage = errorMessage
                )
            </div>
        </div>
    `
)
