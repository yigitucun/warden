@import java.util.Map
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String maskedEmail = ""
@param int codeLength = 6
@param int codeLifetimeMinutes = 10
@param long resendCooldownSeconds = 0
@param boolean sent = false
@param boolean hasError = false
@param String csrfParameterName
@param String csrfToken

!{
    String effectiveRealmBrand = (realmBranding != null && realmBranding.displayName() != null && !realmBranding.displayName().isBlank())
            ? realmBranding.displayName()
            : realmDisplayName;
    Map<String, String> textVars = WardenLocalizer.brandingVars(effectiveRealmBrand, null, null, null);
    String resolvedPageTitle = localizer.brandingText(realmBranding, "passwordless", "pageTitle", "passwordless.otp.verifyPageTitle", textVars, effectiveRealmBrand);
    String resolvedTitle = localizer.brandingLiteral(realmBranding, "passwordless", "title", realmDisplayName, textVars);
    String resolvedSubtitle = localizer.brandingText(realmBranding, "passwordless", "description", "passwordless.otp.verifySubtitle", textVars, maskedEmail);
}

@template.layout.auth(
    localizer = localizer,
    title = resolvedPageTitle,
    realmName = realmName,
    branding = realmBranding,
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            <div class="wb-auth-header space-y-1">
                <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${resolvedTitle}</h1>
                <p class="wb-auth-subtitle text-sm text-muted-foreground">${resolvedSubtitle}</p>
            </div>

            @if(hasError)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${localizer.localize("passwordless.otp.error.invalidCode")}</section>
                </div>
            @elseif(sent)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("passwordless.status.title")}</h2>
                    <section>${localizer.localize("passwordless.otp.status.sent", codeLifetimeMinutes)}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/login/email/verify" class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

                <div class="space-y-2">
                    <label for="passwordless-otp-code" class="label">${localizer.brandingText(realmBranding, "passwordless", "codeLabel", "passwordless.otp.field.code", textVars)}</label>
                    <input id="passwordless-otp-code"
                           name="code"
                           type="text"
                           inputmode="numeric"
                           pattern="[0-9]{${codeLength}}"
                           minlength="${codeLength}"
                           maxlength="${codeLength}"
                           autocomplete="one-time-code"
                           required
                           autofocus
                           placeholder="${"0".repeat(codeLength)}"
                           aria-invalid="${hasError ? "true" : null}"
                           class="input w-full text-center font-mono text-lg tracking-[0.35em] tabular-nums">
                    <p class="text-xs text-muted-foreground text-center tabular-nums">
                        ${localizer.localize("passwordless.otp.field.codeHelp", codeLength, codeLifetimeMinutes)}
                    </p>
                </div>

                <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.brandingText(realmBranding, "passwordless", "buttonText", "passwordless.otp.action.verify", textVars)}
                </button>
            </form>

            <form method="post" action="/realms/${realmName}/login/email/resend" class="text-center">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <button type="submit"
                        class="text-xs text-muted-foreground hover:text-foreground underline-offset-4 hover:underline cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                        data-resend-cooldown="${resendCooldownSeconds}"
                        data-resend-label="${localizer.text("passwordless.otp.action.resend")}"
                        data-resend-wait-label="${localizer.text("passwordless.otp.action.resendWait")}"
                        disabled="${resendCooldownSeconds > 0}">
                    @if(resendCooldownSeconds > 0)
                        ${localizer.localize("passwordless.otp.action.resendWait", resendCooldownSeconds)}
                    @else
                        ${localizer.localize("passwordless.otp.action.resend")}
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
