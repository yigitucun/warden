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
        <div class="max-w-2xl mx-auto space-y-6">
            <div class="space-y-2">
                <a href="/admin/realms" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.realms.action.backToList")}</span>
                </a>
                <div class="space-y-1">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.realms.create.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.realms.create.description")}</p>
                </div>
            </div>

            <div class="rounded-xl border bg-card p-5 sm:p-6">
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
