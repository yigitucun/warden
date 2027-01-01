@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String csrfParameterName
@param String csrfToken
@param boolean sent = false
@param String errorMessage = null
@param boolean turnstileRequired = false
@param String turnstileSiteKey = null
@param String turnstileAction = "signup"
@param BotDetectionProvider botProvider = null
@param String altchaChallengeJson = null

!{
    String effectiveRealmBrand = localizer.effectiveBrandName(realmBranding, realmDisplayName);
}

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("resendVerification.pageTitle", effectiveRealmBrand),
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    branding = realmBranding,
    includeTurnstile = turnstileRequired && botProvider == null && turnstileSiteKey != null && !turnstileSiteKey.isBlank(),
    botProvider = turnstileRequired ? botProvider : null,
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            <div class="wb-auth-header space-y-1">
                <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${effectiveRealmBrand}</h1>
                <p class="wb-auth-subtitle text-sm text-muted-foreground">${localizer.localize("resendVerification.subtitle")}</p>
            </div>

            @if(errorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            @if(sent)
                <div role="status" class="alert" data-variant="success">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("resendVerification.status.title")}</h2>
                    <section>${localizer.localize("resendVerification.status.sent")}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/resend-verification" class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <div class="space-y-2">
                    <label for="resend-email" class="label">${localizer.localize("admin.users.field.email")}</label>
                    <input id="resend-email"
                           name="email"
                           type="email"
                           class="input w-full"
                           placeholder="${localizer.text("admin.users.field.emailPlaceholder")}"
                           required
                           maxlength="254"
                           autocomplete="email"
                           autofocus>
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
                    ${localizer.localize("resendVerification.action.submit")}
                </button>
            </form>

            <div class="border-t pt-4 text-center">
                <a href="/realms/${realmName}/login"
                   class="wb-auth-link text-sm font-medium text-foreground underline-offset-4 hover:underline">
                    ${localizer.localize("forgotPassword.action.backToLogin")}
                </a>
            </div>
        </div>
    `
)
