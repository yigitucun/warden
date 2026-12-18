@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param String name = ""
@param String displayName = ""
@param String errorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.realms.create.title"),
    content = @`
        <div class="space-y-6">
            <div>
                <a href="/admin/realms" class="btn" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left")
                    <span>${localizer.localize("admin.realms.action.backToList")}</span>
                </a>
            </div>

            <div class="flex items-center justify-between gap-4">
                <div>
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.realms.create.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.realms.create.description")}</p>
                </div>
            </div>

            <div class="max-w-xl rounded-xl border border-border bg-card p-6">
                @template.pages.admin.realms.createForm(
                    localizer = localizer,
                    layout = layout,
                    name = name,
                    displayName = displayName,
                    errorMessage = errorMessage
                )
            </div>
        </div>
    `
)
