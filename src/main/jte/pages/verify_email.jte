@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param boolean verified = false

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("verifyEmail.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="flex flex-wrap items-center justify-between gap-2">
                <h1 class="text-lg font-semibold tracking-tight text-foreground min-w-0 truncate">${realmDisplayName}</h1>
                <span class="badge font-mono shrink-0" data-variant="secondary">${realmName}</span>
            </div>

            @if(verified)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("verifyEmail.success.title")}</h2>
                    <section>${localizer.localize("verifyEmail.success.description")}</section>
                </div>
            @else
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("verifyEmail.error.title")}</h2>
                    <section>${localizer.localize("verifyEmail.error.description")}</section>
                </div>
            @endif

            <a href="/realms/${realmName}/login" class="btn w-full" data-variant="primary" data-size="default">
                ${localizer.localize("verifyEmail.action.continueToLogin")}
            </a>
        </div>
    `
)
