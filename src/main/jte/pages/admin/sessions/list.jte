@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.admin.web.AdminSessionView
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.session.application.UserSessionPage
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param UserSessionPage sessionPage
@param List<AdminSessionView> sessions
@param String searchQuery = ""
@param String statusMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.sessions.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.sessions.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.sessions.description", realm.name())}</p>
                </div>
            </div>

            @template.pages.admin.sessions.sessionsSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                sessionPage = sessionPage,
                sessions = sessions,
                searchQuery = searchQuery,
                statusMessage = statusMessage
            )
        </div>
    `
)
