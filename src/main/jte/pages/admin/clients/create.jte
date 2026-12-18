@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param AdminClientForm form
@param String errorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.clients.create.title"),
    content = @`
        <div class="space-y-6">
            <div>
                <a href="/admin/realms/${realm.name()}/clients" class="btn" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left")
                    <span>${localizer.localize("admin.clients.action.backToList")}</span>
                </a>
            </div>

            <div class="flex items-center justify-between gap-4">
                <div>
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.clients.create.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.create.description", realm.name())}</p>
                </div>
            </div>

            <div class="max-w-2xl rounded-xl border border-border bg-card p-6">
                @template.pages.admin.clients.createForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    form = form,
                    errorMessage = errorMessage
                )
            </div>
        </div>
    `
)
