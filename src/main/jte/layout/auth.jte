@import gg.jte.Content
@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenAssets
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String title
@param String realmName = null
@param String realmDisplayName = null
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
    BrandingThemeConfig effectiveTheme = BrandingThemeConfig.resolveEffective(branding);
    boolean hasExplicitThemeColors = branding != null
            && branding.themeConfig() != null
            && branding.themeConfig().hasExplicitColors();
    String pageLayout = effectiveTheme.page().pageLayout().cssValue();
    String logoPosition = effectiveTheme.widget().logoPosition().cssValue();
    String headerAlign = effectiveTheme.widget().headerTextAlignment().cssValue();
    String socialLayout = effectiveTheme.widget().socialButtonsLayout().cssValue();
    String captchaThemeMode = effectiveTheme.widget().captchaWidgetTheme() != null
            ? effectiveTheme.widget().captchaWidgetTheme().cssValue()
            : "auto";
    String resolvedCaptchaTheme = hasExplicitThemeColors
            ? effectiveTheme.effectiveCaptchaTheme()
            : captchaThemeMode;
    String brandingVersionQuery = (branding != null && branding.updatedAt() != null)
            ? "?v=" + branding.updatedAt().toEpochMilli()
            : "";

    boolean hasOrgLogo = orgLogoUrl != null && !orgLogoUrl.isBlank()
            && BrandingThemeConfig.isSafeAssetUrl(orgLogoUrl);
    String brandDisplayName = localizer.effectiveBrandName(branding, realmDisplayName, orgDisplayName);
    boolean hasExplicitThemeLogo = branding != null && branding.themeConfig().hasExplicitLogoUrl();
    String rawLightLogo = hasOrgLogo
            ? orgLogoUrl
            : (hasExplicitThemeLogo
                    ? branding.themeConfig().widget().logoUrl()
                    : (branding != null ? branding.logoUrl() : null));
    String rawDarkLogo = (hasOrgLogo || hasExplicitThemeLogo)
            ? null
            : (branding != null ? branding.logoDarkUrl() : null);
    String lightLogo = (hasExplicitThemeColors && rawLightLogo != null && rawDarkLogo != null && !effectiveTheme.isLightPageSurface())
            ? rawDarkLogo
            : rawLightLogo;
    String darkLogo = (hasExplicitThemeColors && rawLightLogo != null && rawDarkLogo != null)
            ? null
            : rawDarkLogo;
    String customFavicon = (branding != null && branding.themeConfig().hasExplicitFaviconUrl())
            ? branding.themeConfig().page().faviconUrl()
            : (branding != null ? branding.faviconUrl() : null);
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
            <link rel="stylesheet" href="/realms/${realmName}/branding.css${brandingVersionQuery}">
            <link rel="stylesheet" href="/realms/${realmName}/branding/theme.css${brandingVersionQuery}">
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
        <main class="wb-auth-page relative min-h-screen flex flex-col justify-center px-4 py-12"
              data-page-layout="${pageLayout}"
              data-logo-position="${logoPosition}"
              data-header-align="${headerAlign}"
              data-social-layout="${socialLayout}"
              data-captcha-theme="${resolvedCaptchaTheme}">
            <div class="wb-auth-locale absolute top-4 right-4 z-10">
                @template.tag.localeSwitcher(localizer = localizer)
            </div>
            <div class="wb-auth-shell w-full ${maxWidthClass} space-y-6">
                @if(!"none".equals(logoPosition) || hasOrgLogo)
                    <div class="wb-auth-brand flex items-center gap-2.5">
                        @if(lightLogo != null && darkLogo != null)
                            <img src="${lightLogo}" alt="${brandDisplayName}" class="wb-auth-logo w-auto max-w-[180px] object-contain dark:hidden">
                            <img src="${darkLogo}" alt="${brandDisplayName}" class="wb-auth-logo hidden w-auto max-w-[180px] object-contain dark:block">
                        @elseif(lightLogo != null)
                            <img src="${lightLogo}" alt="${brandDisplayName}" class="wb-auth-logo w-auto max-w-[180px] object-contain">
                        @elseif(darkLogo != null)
                            <img src="${darkLogo}" alt="${brandDisplayName}" class="wb-auth-logo w-auto max-w-[180px] object-contain">
                        @else
                            @template.tag.icon(name = "logo", className = "size-5 shrink-0")
                        @endif
                        <span class="text-base font-semibold tracking-tight">${brandDisplayName}</span>
                    </div>
                @endif

                ${content}

                @if(hasFooter)
                    <footer class="wb-auth-footer space-y-2 text-center text-xs">
                        @if(branding.footerText() != null)
                            <p>${branding.footerText()}</p>
                        @endif
                        @if(branding.supportUrl() != null || branding.privacyUrl() != null || branding.termsUrl() != null)
                            <nav aria-label="${localizer.text("auth.footer.linksLabel")}" class="flex flex-wrap items-center justify-center gap-x-4 gap-y-1">
                                @if(branding.supportUrl() != null)
                                    @if(branding.supportUrl().startsWith("mailto:"))
                                        <a href="${branding.supportUrl()}" class="underline-offset-4 hover:underline">
                                            ${localizer.localize("auth.footer.support")}
                                        </a>
                                    @else
                                        <a href="${branding.supportUrl()}" target="_blank" rel="noopener noreferrer" class="underline-offset-4 hover:underline">
                                            ${localizer.localize("auth.footer.support")}
                                        </a>
                                    @endif
                                @endif
                                @if(branding.privacyUrl() != null)
                                    <a href="${branding.privacyUrl()}" target="_blank" rel="noopener noreferrer" class="underline-offset-4 hover:underline">
                                        ${localizer.localize("auth.footer.privacy")}
                                    </a>
                                @endif
                                @if(branding.termsUrl() != null)
                                    <a href="${branding.termsUrl()}" target="_blank" rel="noopener noreferrer" class="underline-offset-4 hover:underline">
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
