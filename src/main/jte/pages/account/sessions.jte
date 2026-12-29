@import java.util.List
@import com.yigitucun.warden.mfa.domain.UserTrustedDevice
@import com.yigitucun.warden.session.domain.UserSession
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param User user
@param String activeTab
@param String csrfHeaderName
@param String csrfParameterName
@param String csrfToken
@param boolean canAccessAdminConsole = false
@param String adminConsoleUrl = "/admin"
@param List<UserSession> activeSessions = List.of()
@param List<UserTrustedDevice> trustedDevices = List.of()
@param String currentSessionId = ""
@param String sessionsStatusMessage = null
@param String trustedDevicesStatusMessage = null

@template.layout.account(
    localizer = localizer,
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    user = user,
    pageTitle = localizer.text("account.sessions.title"),
    csrfHeaderName = csrfHeaderName,
    csrfParameterName = csrfParameterName,
    csrfToken = csrfToken,
    canAccessAdminConsole = canAccessAdminConsole,
    adminConsoleUrl = adminConsoleUrl,
    content = @`
        <div class="w-full space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("account.sessions.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("account.sessions.description")}</p>
            </div>

            @template.pages.account.tabs(
                localizer = localizer,
                realmName = realmName,
                activeAccountTab = "sessions"
            )

            @template.pages.account.sessionsSection(
                localizer = localizer,
                realmName = realmName,
                csrfParameterName = csrfParameterName,
                csrfToken = csrfToken,
                activeSessions = activeSessions,
                currentSessionId = currentSessionId,
                sessionsStatusMessage = sessionsStatusMessage
            )

            @template.pages.account.trustedDevicesSection(
                localizer = localizer,
                realmName = realmName,
                csrfParameterName = csrfParameterName,
                csrfToken = csrfToken,
                trustedDevices = trustedDevices,
                trustedDevicesStatusMessage = trustedDevicesStatusMessage
            )
        </div>
    `
)
