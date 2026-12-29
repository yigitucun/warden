@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param boolean valid = false
@param String token = ""
@param String csrfParameterName = "_csrf"
@param String csrfToken = ""

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("passwordless.magicLink.confirmPageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${realmDisplayName}</h1>

            @if(valid)
                <div class="space-y-2">
                    <h2 class="text-base font-medium text-foreground">${localizer.localize("passwordless.magicLink.confirm.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("passwordless.magicLink.confirm.description")}</p>
                </div>

                <form method="post" action="/realms/${realmName}/login/magic" class="space-y-4">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    <input type="hidden" name="token" value="${token}">
                    <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                        ${localizer.localize("passwordless.magicLink.confirm.action")}
                    </button>
                </form>

                <a href="/realms/${realmName}/login" class="btn w-full" data-variant="ghost" data-size="default">
                    ${localizer.localize("login.mfa.action.backToLogin")}
                </a>
            @else
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("passwordless.magicLink.error.title")}</h2>
                    <section>${localizer.localize("passwordless.magicLink.error.description")}</section>
                </div>

                <a href="/realms/${realmName}/login" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("login.mfa.action.backToLogin")}
                </a>
            @endif
        </div>
    `
)
