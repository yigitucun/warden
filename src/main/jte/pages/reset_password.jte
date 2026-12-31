@import java.util.Map
@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.credential.application.CredentialService
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param Realm realm
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String csrfParameterName
@param String csrfToken
@param String token = ""
@param boolean tokenValid = false
@param String errorMessage = null
@param boolean turnstileRequired = false
@param String turnstileSiteKey = null
@param String turnstileAction = "password_reset"
@param BotDetectionProvider botProvider = null
@param String altchaChallengeJson = null

!{
    String effectiveRealmBrand = (realmBranding != null && realmBranding.displayName() != null && !realmBranding.displayName().isBlank())
            ? realmBranding.displayName()
            : realmDisplayName;
    Map<String, String> textVars = WardenLocalizer.brandingVars(effectiveRealmBrand, null, null, null);
    String resolvedPageTitle = localizer.brandingText(realmBranding, "reset-password", "pageTitle", "resetPassword.pageTitle", textVars, effectiveRealmBrand);
    String resolvedTitle = localizer.brandingLiteral(realmBranding, "reset-password", "title", realmDisplayName, textVars);
    String resolvedSubtitle = localizer.brandingText(realmBranding, "reset-password", "description", "resetPassword.subtitle", textVars);
}

@template.layout.auth(
    localizer = localizer,
    title = resolvedPageTitle,
    realmName = realmName,
    branding = realmBranding,
    includeTurnstile = turnstileRequired && botProvider == null && turnstileSiteKey != null && !turnstileSiteKey.isBlank(),
    botProvider = turnstileRequired ? botProvider : null,
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            <div class="wb-auth-header space-y-1">
                <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${resolvedTitle}</h1>
                <p class="wb-auth-subtitle text-sm text-muted-foreground">${resolvedSubtitle}</p>
            </div>

            @if(!tokenValid)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("resetPassword.error.invalidTokenTitle")}</h2>
                    <section>${localizer.localize("resetPassword.error.invalidTokenDescription")}</section>
                </div>

                <a href="/realms/${realmName}/forgot-password" class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default">
                    ${localizer.localize("resetPassword.action.requestNewLink")}
                </a>
            @else
                @if(errorMessage != null)
                    <div role="alert" class="alert" data-variant="destructive">
                        @template.tag.icon(name = "alert-circle")
                        <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                        <section>${errorMessage}</section>
                    </div>
                @endif

                <form method="post" action="/realms/${realmName}/reset-password" class="space-y-4">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    <input type="hidden" name="token" value="${token}">

                    <div class="space-y-2">
                        <label for="reset-new-password" class="label">${localizer.localize("admin.users.field.newPassword")}</label>
                        <input id="reset-new-password"
                               name="password"
                               type="password"
                               value=""
                               class="input w-full"
                               placeholder="${localizer.text("admin.users.field.passwordPlaceholder")}"
                               aria-describedby="reset-new-password-help"
                               required
                               minlength="${realm.passwordMinLength()}"
                               maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                               autocomplete="new-password"
                               autofocus>
                        <p id="reset-new-password-help" class="text-xs text-muted-foreground">
                            ${localizer.localize("admin.users.field.newPasswordHelp", realm.passwordMinLength(), CredentialService.MAX_PASSWORD_LENGTH)}
                        </p>
                    </div>

                    <div class="space-y-2">
                        <label for="reset-confirm-password" class="label">${localizer.localize("admin.users.field.confirmPassword")}</label>
                        <input id="reset-confirm-password"
                               name="confirmPassword"
                               type="password"
                               value=""
                               class="input w-full"
                               placeholder="${localizer.text("admin.users.field.confirmPasswordPlaceholder")}"
                               required
                               minlength="${realm.passwordMinLength()}"
                               maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                               autocomplete="new-password">
                    </div>

                    @template.tag.botWidget(
                        localizer = localizer,
                        required = turnstileRequired,
                        provider = botProvider,
                        realmName = realmName,
                        siteKey = turnstileSiteKey,
                        action = turnstileAction,
                        altchaChallengeJson = altchaChallengeJson
                    )

                    <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                        ${localizer.brandingText(realmBranding, "reset-password", "buttonText", "resetPassword.action.submit", textVars)}
                    </button>
                </form>
            @endif

            <div class="border-t pt-4 text-center">
                <a href="/realms/${realmName}/login"
                   class="wb-auth-link text-sm font-medium text-foreground underline-offset-4 hover:underline">
                    ${localizer.brandingText(realmBranding, "reset-password", "backToLoginText", "forgotPassword.action.backToLogin", textVars)}
                </a>
            </div>
        </div>
    `
)
