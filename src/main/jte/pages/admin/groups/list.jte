@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.application.GroupSummaryPage
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param GroupSummaryPage groupPage
@param String searchQuery = ""
@param String statusMessage = null
@param String errorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.groups.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.groups.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.description", realm.name())}</p>
                </div>
                <a href="/admin/realms/${realm.name()}/groups/new" class="btn shrink-0 self-start sm:self-auto" data-variant="primary">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.groups.action.create")}</span>
                </a>
            </div>

            @template.pages.admin.groups.groupsSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                groupPage = groupPage,
                searchQuery = searchQuery,
                statusMessage = statusMessage,
                errorMessage = errorMessage
            )
        </div>
    `
)
