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
@param String turnstileAction = "password_reset"

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("forgotPassword.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    includeTurnstile = turnstileRequired && turnstileSiteKey != null && !turnstileSiteKey.isBlank(),
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-1">
                <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${realmDisplayName}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("forgotPassword.subtitle")}</p>
            </div>

            @if(errorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            @if(sent)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("forgotPassword.status.title")}</h2>
                    <section>${localizer.localize("forgotPassword.status.sent")}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/forgot-password" class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <div class="space-y-2">
                    <label for="forgot-email" class="label">${localizer.localize("admin.users.field.email")}</label>
                    <input id="forgot-email"
                           name="email"
                           type="email"
                           class="input w-full"
                           placeholder="${localizer.text("admin.users.field.emailPlaceholder")}"
                           required
                           maxlength="254"
                           autocomplete="email"
                           autofocus>
                </div>
                @if(turnstileRequired && turnstileSiteKey != null && !turnstileSiteKey.isBlank())
                    <div class="flex justify-center pt-1">
                        <div class="cf-turnstile"
                             data-sitekey="${turnstileSiteKey}"
                             data-action="${turnstileAction}"
                             data-theme="auto"
                             data-warden-turnstile="true"></div>
                    </div>
                @endif
                <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("forgotPassword.action.submit")}
                </button>
            </form>

            <div class="border-t pt-4 text-center">
                <a href="/realms/${realmName}/login"
                   class="text-sm font-medium text-foreground underline-offset-4 hover:underline">
                    ${localizer.localize("forgotPassword.action.backToLogin")}
                </a>
            </div>
        </div>
    `
)
