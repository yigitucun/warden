@import gg.jte.Content
@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenAssets
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String title
@param String realmName = null
@param RealmBranding branding = null
@param String orgBrandingCssUrl = null
@param String orgDisplayName = null
@param String orgLogoUrl = null
@param String maxWidthClass = "max-w-sm"
@param String csrfHeaderName = null
@param String csrfToken = null
@param boolean includePasskeys = false
@param boolean includeMfaOtp = false
@param boolean includeTurnstile = false
@param BotDetectionProvider botProvider = null
@param Content content

!{
    boolean hasOrgDisplayName = orgDisplayName != null && !orgDisplayName.isBlank();
    boolean hasOrgLogo = orgLogoUrl != null && !orgLogoUrl.isBlank()
            && (orgLogoUrl.startsWith("https://") || (orgLogoUrl.startsWith("/") && !orgLogoUrl.startsWith("//")));
    String brandDisplayName = hasOrgDisplayName
            ? orgDisplayName
            : ((branding != null && branding.displayName() != null && !branding.displayName().isBlank())
                    ? branding.displayName()
                    : localizer.text("app.name"));
    String lightLogo = hasOrgLogo ? orgLogoUrl : (branding != null ? branding.logoUrl() : null);
    String darkLogo = hasOrgLogo ? null : (branding != null ? branding.logoDarkUrl() : null);
    String customFavicon = branding != null ? branding.faviconUrl() : null;
    boolean hasFooter = branding != null && (
            branding.footerText() != null
                    || branding.supportUrl() != null
                    || branding.privacyUrl() != null
                    || branding.termsUrl() != null
    );
}

@template.layout.main(
    title = title,
    faviconUrl = customFavicon,
    localizer = localizer,
    head = @`
        @if(csrfToken != null && !csrfToken.isBlank())
            <meta name="_csrf" content="${csrfToken}">
            <meta name="_csrf_header" content="${csrfHeaderName != null && !csrfHeaderName.isBlank() ? csrfHeaderName : "X-CSRF-TOKEN"}">
        @endif
        @if(realmName != null && !realmName.isBlank())
            <link rel="stylesheet" href="/realms/${realmName}/branding.css">
        @endif
        @if(orgBrandingCssUrl != null && !orgBrandingCssUrl.isBlank())
            <link rel="stylesheet" href="${orgBrandingCssUrl}">
        @endif
        @if(includePasskeys)
            <script src="${WardenAssets.url("/js/passkeys.js")}" defer></script>
        @endif
        @if(includeMfaOtp)
            <script src="${WardenAssets.url("/js/input-otp.min.js")}" defer></script>
            <script src="${WardenAssets.url("/js/mfa-login.js")}" defer></script>
        @endif
        @if(botProvider == BotDetectionProvider.ALTCHA)
            <script src="${WardenAssets.url("/js/warden-altcha.js")}" defer></script>
        @elseif(botProvider == BotDetectionProvider.RECAPTCHA_V2)
            <script src="https://www.google.com/recaptcha/api.js" async defer></script>
        @elseif(botProvider == BotDetectionProvider.HCAPTCHA)
            <script src="https://js.hcaptcha.com/1/api.js" async defer></script>
        @elseif(botProvider == BotDetectionProvider.TURNSTILE || includeTurnstile)
            <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
        @endif
    `,
    content = @`
        <main class="relative min-h-screen bg-background flex flex-col items-center justify-center px-4 py-12">
            <div class="absolute top-4 right-4 z-10">
                @template.tag.localeSwitcher(localizer = localizer)
            </div>
            <div class="w-full ${maxWidthClass} space-y-6">
                <div class="flex items-center justify-center gap-2.5 text-foreground">
                    @if(lightLogo != null && darkLogo != null)
                        <img src="${lightLogo}" alt="${brandDisplayName}" class="h-8 w-auto max-w-[180px] object-contain dark:hidden">
                        <img src="${darkLogo}" alt="${brandDisplayName}" class="hidden h-8 w-auto max-w-[180px] object-contain dark:block">
                    @elseif(lightLogo != null)
                        <img src="${lightLogo}" alt="${brandDisplayName}" class="h-8 w-auto max-w-[180px] object-contain">
                    @elseif(darkLogo != null)
                        <img src="${darkLogo}" alt="${brandDisplayName}" class="h-8 w-auto max-w-[180px] object-contain">
                    @else
                        @template.tag.icon(name = "logo", className = "size-5 shrink-0")
                    @endif
                    <span class="text-base font-semibold tracking-tight">${brandDisplayName}</span>
                </div>

                ${content}

                @if(hasFooter)
                    <footer class="space-y-2 text-center text-xs text-muted-foreground">
                        @if(branding.footerText() != null)
                            <p>${branding.footerText()}</p>
                        @endif
                        @if(branding.supportUrl() != null || branding.privacyUrl() != null || branding.termsUrl() != null)
                            <nav aria-label="${localizer.text("auth.footer.linksLabel")}" class="flex flex-wrap items-center justify-center gap-x-4 gap-y-1">
                                @if(branding.supportUrl() != null)
                                    @if(branding.supportUrl().startsWith("mailto:"))
                                        <a href="${branding.supportUrl()}" class="hover:text-foreground underline-offset-4 hover:underline">
                                            ${localizer.localize("auth.footer.support")}
                                        </a>
                                    @else
                                        <a href="${branding.supportUrl()}" target="_blank" rel="noopener noreferrer" class="hover:text-foreground underline-offset-4 hover:underline">
                                            ${localizer.localize("auth.footer.support")}
                                        </a>
                                    @endif
                                @endif
                                @if(branding.privacyUrl() != null)
                                    <a href="${branding.privacyUrl()}" target="_blank" rel="noopener noreferrer" class="hover:text-foreground underline-offset-4 hover:underline">
                                        ${localizer.localize("auth.footer.privacy")}
                                    </a>
                                @endif
                                @if(branding.termsUrl() != null)
                                    <a href="${branding.termsUrl()}" target="_blank" rel="noopener noreferrer" class="hover:text-foreground underline-offset-4 hover:underline">
                                        ${localizer.localize("auth.footer.terms")}
                                    </a>
                                @endif
                            </nav>
                        @endif
                    </footer>
                @endif
            </div>
        </main>
    `
)
