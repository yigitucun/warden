@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String username
@param String csrfParameterName
@param String csrfToken
@param boolean hasError = false

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("login.mfa.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-1">
                <div class="flex flex-wrap items-center justify-between gap-2">
                    <h1 class="text-lg font-semibold tracking-tight text-foreground min-w-0 truncate">${realmDisplayName}</h1>
                    <span class="badge font-mono shrink-0" data-variant="secondary">${realmName}</span>
                </div>
                <p class="text-sm text-muted-foreground">${localizer.localize("login.mfa.subtitle", username)}</p>
            </div>

            @if(hasError)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("login.mfa.error.title")}</h2>
                    <section>${localizer.localize("login.mfa.error.invalidCode")}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/login/mfa" class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <div class="space-y-2">
                    <label for="mfa-code" class="label">${localizer.localize("login.mfa.field.code")}</label>
                    <input id="mfa-code"
                           name="code"
                           type="text"
                           class="input w-full font-mono text-sm tracking-wider"
                           placeholder="${localizer.text("login.mfa.field.codePlaceholder")}"
                           required
                           maxlength="16"
                           autocomplete="one-time-code"
                           autofocus>
                </div>
                <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("login.mfa.action.verify")}
                </button>
            </form>

            <div class="border-t pt-4 text-center">
                <a href="/realms/${realmName}/login"
                   class="text-sm font-medium text-foreground underline-offset-4 hover:underline">
                    ${localizer.localize("login.mfa.action.backToLogin")}
                </a>
            </div>
        </div>
    `
)
