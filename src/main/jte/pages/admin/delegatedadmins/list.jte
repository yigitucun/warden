@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminView
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<DelegatedRealmAdminView> delegatedAdmins
@param List<User> candidates = List.of()
@param String formUserId = ""
@param String formAccessLevel = "REALM_ADMIN"
@param boolean openAssignModal = false
@param String statusMessage = null
@param String errorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.delegatedAdmins.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.delegatedAdmins.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.delegatedAdmins.description", realm.name())}</p>
                </div>
                @if(!candidates.isEmpty())
                    <button type="button"
                            class="btn shrink-0 self-start sm:self-auto"
                            data-variant="primary"
                            data-dialog-open="assign-delegated-admin-dialog">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.delegatedAdmins.action.assign")}</span>
                    </button>
                @endif
            </div>

            @template.pages.admin.delegatedadmins.delegatedAdminsSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                delegatedAdmins = delegatedAdmins,
                candidates = candidates,
                formUserId = formUserId,
                formAccessLevel = formAccessLevel,
                openAssignModal = openAssignModal,
                statusMessage = statusMessage,
                errorMessage = errorMessage
            )
        </div>
    `
)
