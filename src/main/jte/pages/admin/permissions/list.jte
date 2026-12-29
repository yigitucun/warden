@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.permission.application.PermissionSummaryPage
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param PermissionSummaryPage permissionPage
@param String searchQuery = ""
@param String formName = ""
@param String formDescription = ""
@param boolean openCreateModal = false
@param String statusMessage = null
@param String errorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.permissions.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.permissions.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.permissions.description", realm.name())}</p>
                </div>
                @if(layout.canEditActiveRealm())
                    <button type="button"
                            class="btn shrink-0 self-start sm:self-auto"
                            data-variant="primary"
                            data-dialog-open="create-permission-dialog">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.permissions.action.create")}</span>
                    </button>
                @endif
            </div>

            @template.pages.admin.permissions.permissionsSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                permissionPage = permissionPage,
                searchQuery = searchQuery,
                formName = formName,
                formDescription = formDescription,
                openCreateModal = openCreateModal,
                statusMessage = statusMessage,
                errorMessage = errorMessage
            )
        </div>
    `
)
