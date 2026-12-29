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

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("passwordless.otp.verifyPageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-1">
                <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${realmDisplayName}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("passwordless.otp.verifySubtitle", maskedEmail)}</p>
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
                    <label for="passwordless-otp-code" class="label">${localizer.localize("passwordless.otp.field.code")}</label>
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
                    ${localizer.localize("passwordless.otp.action.verify")}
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
                   class="text-sm font-medium text-foreground underline-offset-4 hover:underline">
                    ${localizer.localize("login.mfa.action.backToLogin")}
                </a>
            </div>
        </div>
    `
)
