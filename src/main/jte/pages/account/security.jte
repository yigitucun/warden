@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param Realm realm
@param String realmName
@param String realmDisplayName
@param User user
@param String activeTab
@param String csrfHeaderName
@param String csrfParameterName
@param String csrfToken
@param String passwordErrorMessage = null
@param String passwordStatusMessage = null

@template.layout.account(
    localizer = localizer,
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    user = user,
    activeTab = activeTab,
    pageTitle = localizer.text("account.security.title"),
    csrfHeaderName = csrfHeaderName,
    csrfParameterName = csrfParameterName,
    csrfToken = csrfToken,
    content = @`
        <div class="space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("account.security.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("account.security.description")}</p>
            </div>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                @template.pages.account.passwordForm(
                    localizer = localizer,
                    realm = realm,
                    realmName = realmName,
                    csrfParameterName = csrfParameterName,
                    csrfToken = csrfToken,
                    passwordErrorMessage = passwordErrorMessage,
                    passwordStatusMessage = passwordStatusMessage
                )
            </section>
        </div>
    `
)
