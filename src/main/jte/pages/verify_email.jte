@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param boolean confirmPending = false
@param boolean verified = false
@param String token = ""
@param String csrfParameterName = "_csrf"
@param String csrfToken = ""

!{
    String effectiveRealmBrand = localizer.effectiveBrandName(realmBranding, realmDisplayName);
}

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("verifyEmail.pageTitle", effectiveRealmBrand),
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    branding = realmBranding,
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            <div class="wb-auth-header">
                <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${effectiveRealmBrand}</h1>
            </div>

            @if(confirmPending)
                <div class="space-y-2">
                    <h2 class="text-base font-medium text-foreground">${localizer.localize("verifyEmail.confirm.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("verifyEmail.confirm.description")}</p>
                </div>

                <form method="post" action="/realms/${realmName}/verify-email" class="space-y-4">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    <input type="hidden" name="token" value="${token}">
                    <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                        ${localizer.localize("verifyEmail.action.confirm")}
                    </button>
                </form>

                <a href="/realms/${realmName}/login" class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default">
                    ${localizer.localize("verifyEmail.action.continueToLogin")}
                </a>
            @elseif(verified)
                <div role="status" class="alert" data-variant="success">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("verifyEmail.success.title")}</h2>
                    <section>${localizer.localize("verifyEmail.success.description")}</section>
                </div>

                <a href="/realms/${realmName}/login" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("verifyEmail.action.continueToLogin")}
                </a>
            @else
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("verifyEmail.error.title")}</h2>
                    <section>${localizer.localize("verifyEmail.error.description")}</section>
                </div>

                <a href="/realms/${realmName}/login" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("verifyEmail.action.continueToLogin")}
                </a>
            @endif
        </div>
    `
)
