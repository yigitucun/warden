@import java.util.List
@import com.yigitucun.warden.mfa.application.TotpSetupData
@import com.yigitucun.warden.passkey.domain.UserPasskey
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
@param boolean canAccessAdminConsole = false
@param String adminConsoleUrl = "/admin"
@param String passwordErrorMessage = null
@param String passwordStatusMessage = null
@param String passwordWarningMessage = null
@param boolean mfaEnabled = false
@param boolean recoveryCodesEnabled = true
@param boolean mfaSetupRequired = false
@param boolean canDisableTotp = true
@param boolean hasPassword = true
@param boolean emailMfaRealmEnabled = false
@param boolean emailMfaEnabled = false
@param boolean emailMfaHasEmail = false
@param boolean emailMfaEligible = false
@param String emailMfaMaskedEmail = ""
@param int emailMfaCodeLength = 6
@param int emailMfaCodeLifetimeMinutes = 5
@param boolean canDisableEmailMfa = true
@param String emailMfaErrorMessage = null
@param String emailMfaStatusMessage = null
@param TotpSetupData mfaSetupData = null
@param long unusedRecoveryCodes = 0
@param List<String> oneTimeRecoveryCodes = List.of()
@param String mfaErrorMessage = null
@param String mfaStatusMessage = null
@param boolean passkeysEnabled = true
@param List<UserPasskey> passkeys = List.of()

@template.layout.account(
    localizer = localizer,
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    user = user,
    pageTitle = localizer.text("account.security.title"),
    csrfHeaderName = csrfHeaderName,
    csrfParameterName = csrfParameterName,
    csrfToken = csrfToken,
    canAccessAdminConsole = canAccessAdminConsole,
    adminConsoleUrl = adminConsoleUrl,
    includePasskeys = true,
    content = @`
        <div class="w-full space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("account.security.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("account.security.description")}</p>
            </div>

            @template.pages.account.tabs(
                localizer = localizer,
                realmName = realmName,
                activeAccountTab = "security"
            )

            @if(mfaSetupRequired)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-triangle")
                    <h2>${localizer.localize("account.mfa.requiredTitle")}</h2>
                    <section>${localizer.localize("account.mfa.requiredDescription")}</section>
                </div>
            @endif

            @template.pages.account.mfaSection(
                localizer = localizer,
                realmName = realmName,
                csrfParameterName = csrfParameterName,
                csrfToken = csrfToken,
                mfaEnabled = mfaEnabled,
                recoveryCodesEnabled = recoveryCodesEnabled,
                canDisableTotp = canDisableTotp,
                hasPassword = hasPassword,
                mfaSetupData = mfaSetupData,
                unusedRecoveryCodes = unusedRecoveryCodes,
                oneTimeRecoveryCodes = oneTimeRecoveryCodes,
                mfaErrorMessage = mfaErrorMessage,
                mfaStatusMessage = mfaStatusMessage
            )

            @if(emailMfaRealmEnabled)
                @template.pages.account.emailMfaSection(
                    localizer = localizer,
                    realmName = realmName,
                    csrfParameterName = csrfParameterName,
                    csrfToken = csrfToken,
                    emailMfaEnabled = emailMfaEnabled,
                    emailMfaHasEmail = emailMfaHasEmail,
                    emailMfaEligible = emailMfaEligible,
                    emailMfaMaskedEmail = emailMfaMaskedEmail,
                    emailMfaCodeLength = emailMfaCodeLength,
                    emailMfaCodeLifetimeMinutes = emailMfaCodeLifetimeMinutes,
                    canDisableEmailMfa = canDisableEmailMfa,
                    hasPassword = hasPassword,
                    emailMfaErrorMessage = emailMfaErrorMessage,
                    emailMfaStatusMessage = emailMfaStatusMessage
                )
            @endif

            @template.pages.account.passkeysSection(
                localizer = localizer,
                realmName = realmName,
                passkeysEnabled = passkeysEnabled,
                passkeys = passkeys
            )

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.profile.passwordSection.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize(hasPassword ? "account.password.subtitle" : "account.password.subtitleNoPassword")}</p>
                </div>
                <div class="border-t pt-5">
                    @template.pages.account.passwordForm(
                        localizer = localizer,
                        realm = realm,
                        realmName = realmName,
                        csrfParameterName = csrfParameterName,
                        csrfToken = csrfToken,
                        hasPassword = hasPassword,
                        passwordErrorMessage = passwordErrorMessage,
                        passwordStatusMessage = passwordStatusMessage,
                        passwordWarningMessage = passwordWarningMessage
                    )
                </div>
            </section>
        </div>
    `
)
