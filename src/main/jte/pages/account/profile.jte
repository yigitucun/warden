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
@param String email = ""
@param String firstName = ""
@param String lastName = ""
@param String profileErrorMessage = null
@param String profileStatusMessage = null

@template.layout.account(
    localizer = localizer,
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    user = user,
    activeTab = activeTab,
    pageTitle = localizer.text("account.profile.title"),
    csrfHeaderName = csrfHeaderName,
    csrfParameterName = csrfParameterName,
    csrfToken = csrfToken,
    content = @`
        <div class="space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("account.profile.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("account.profile.description")}</p>
            </div>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                @template.pages.account.profileForm(
                    localizer = localizer,
                    realmName = realmName,
                    user = user,
                    csrfParameterName = csrfParameterName,
                    csrfToken = csrfToken,
                    email = email,
                    firstName = firstName,
                    lastName = lastName,
                    profileErrorMessage = profileErrorMessage,
                    profileStatusMessage = profileStatusMessage
                )
            </section>
        </div>
    `
)
