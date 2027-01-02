@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param int statusCode
@param String errorTitle
@param String errorDescription
@param String realmName = null
@param RealmBranding realmBranding = null
@param String accountPortalUrl = null
@param boolean isAdmin = false

!{
    String customFavicon = (realmBranding != null && realmBranding.themeConfig().hasExplicitFaviconUrl())
            ? realmBranding.themeConfig().page().faviconUrl()
            : (realmBranding != null ? realmBranding.faviconUrl() : null);
    String brandingVersionQuery = (realmBranding != null && realmBranding.updatedAt() != null)
            ? "?v=" + realmBranding.updatedAt().toEpochMilli()
            : "";
    boolean isRealmPage = realmName != null && !realmName.isBlank();
}

@template.layout.main(
    title = localizer.text("error.pageTitle", statusCode, errorTitle),
    faviconUrl = customFavicon,
    localizer = localizer,
    head = @`
        @if(isRealmPage)
            <link rel="stylesheet" href="/realms/${realmName}/branding.css">
            <link rel="stylesheet" href="/realms/${realmName}/branding/theme.css${brandingVersionQuery}">
        @endif
    `,
    content = @`
        <main class="${isRealmPage ? "wb-auth-page " : ""}min-h-screen bg-background flex flex-col items-center justify-center px-6 py-12 text-center">
            <div class="w-full max-w-md space-y-6">
                <p class="text-7xl sm:text-8xl font-bold tracking-tight tabular-nums text-foreground leading-none">
                    ${statusCode}
                </p>

                <div class="space-y-2">
                    <h1 class="text-2xl font-semibold tracking-tight text-foreground">${errorTitle}</h1>
                    <p class="text-sm text-muted-foreground leading-relaxed">${errorDescription}</p>
                    @if(statusCode == 404 && isAdmin)
                        <p class="text-sm font-medium text-foreground">${localizer.localize("error.404.hint")}</p>
                    @endif
                </div>

                <div class="pt-2">
                    @if(accountPortalUrl != null && !accountPortalUrl.isBlank())
                        <a href="${accountPortalUrl}" class="btn" data-variant="primary" data-size="default">
                            @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                            <span>${localizer.localize("error.action.backToAccount")}</span>
                        </a>
                    @elseif(isAdmin)
                        <a href="/admin" class="btn" data-variant="primary" data-size="default">
                            @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                            <span>${localizer.localize("error.action.backToAdmin")}</span>
                        </a>
                    @elseif(isRealmPage)
                        <a href="/realms/${realmName}/login" class="btn" data-variant="primary" data-size="default">
                            @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                            <span>${localizer.localize("forgotPassword.action.backToLogin")}</span>
                        </a>
                    @else
                        <a href="/admin" class="btn" data-variant="primary" data-size="default">
                            @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                            <span>${localizer.localize("error.action.backToAdmin")}</span>
                        </a>
                    @endif
                </div>
            </div>
        </main>
    `
)
