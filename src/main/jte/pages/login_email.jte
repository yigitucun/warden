@import java.util.Map
@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String csrfParameterName
@param String csrfToken
@param boolean otpEnabled = false
@param boolean magicLinkEnabled = false
@param String selectedMethod = "otp"
@param String email = ""
@param boolean magicLinkSent = false
@param String errorMessage = null
@param boolean turnstileRequired = false
@param String turnstileSiteKey = null
@param String turnstileAction = "login"
@param BotDetectionProvider botProvider = null
@param String altchaChallengeJson = null

!{
    boolean showMethodSwitcher = otpEnabled && magicLinkEnabled;
    boolean isMagicLink = "magic_link".equals(selectedMethod) && magicLinkEnabled;
    String effectiveRealmBrand = (realmBranding != null && realmBranding.displayName() != null && !realmBranding.displayName().isBlank())
            ? realmBranding.displayName()
            : realmDisplayName;
    Map<String, String> textVars = WardenLocalizer.brandingVars(effectiveRealmBrand, null, null, null);
    String resolvedPageTitle = localizer.brandingText(realmBranding, "passwordless", "pageTitle", "passwordless.pageTitle", textVars, effectiveRealmBrand);
    String resolvedTitle = localizer.brandingLiteral(realmBranding, "passwordless", "title", realmDisplayName, textVars);
    String resolvedSubtitle = isMagicLink
            ? localizer.brandingText(realmBranding, "passwordless", "description", "passwordless.magicLink.subtitle", textVars)
            : localizer.brandingText(realmBranding, "passwordless", "description", "passwordless.otp.subtitle", textVars);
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

            @if(showMethodSwitcher)
                <nav aria-label="${localizer.text("passwordless.switcher.label")}" class="tabs w-full" data-variant="segmented">
                    <a href="/realms/${realmName}/login/email?method=otp"
                       class="flex-1 justify-center text-xs ${!isMagicLink ? "font-medium" : ""}"
                       aria-current="${!isMagicLink ? "page" : null}">
                        ${localizer.localize("passwordless.switcher.otp")}
                    </a>
                    <a href="/realms/${realmName}/login/email?method=magic_link"
                       class="flex-1 justify-center text-xs ${isMagicLink ? "font-medium" : ""}"
                       aria-current="${isMagicLink ? "page" : null}">
                        ${localizer.localize("passwordless.switcher.magicLink")}
                    </a>
                </nav>
            @endif

            @if(errorMessage != null && !errorMessage.isBlank())
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            @if(magicLinkSent)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("passwordless.status.title")}</h2>
                    <section>${localizer.localize("passwordless.magicLink.status.sent")}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/login/email" class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <input type="hidden" name="method" value="${isMagicLink ? "magic_link" : "otp"}">

                <div class="space-y-2">
                    <label for="passwordless-email" class="label">${localizer.brandingText(realmBranding, "passwordless", "emailLabel", "admin.users.field.email", textVars)}</label>
                    <input id="passwordless-email"
                           name="email"
                           type="email"
                           class="input w-full"
                           value="${email}"
                           placeholder="${localizer.brandingText(realmBranding, "passwordless", "emailPlaceholder", "admin.users.field.emailPlaceholder", textVars)}"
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
                    @if(isMagicLink)
                        ${localizer.brandingText(realmBranding, "passwordless", "buttonText", "passwordless.magicLink.action.send", textVars)}
                    @else
                        ${localizer.brandingText(realmBranding, "passwordless", "buttonText", "passwordless.otp.action.send", textVars)}
                    @endif
                </button>
            </form>

            <div class="border-t pt-4 text-center">
                <a href="/realms/${realmName}/login"
                   class="wb-auth-link text-sm font-medium text-foreground underline-offset-4 hover:underline">
                    ${localizer.brandingText(realmBranding, "passwordless", "backToLoginText", "login.mfa.action.backToLogin", textVars)}
                </a>
            </div>
        </div>
    `
)
