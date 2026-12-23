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
    includeMfaOtp = true,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-1">
                <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${realmDisplayName}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("login.mfa.subtitle", username)}</p>
            </div>

            @if(hasError)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("login.mfa.error.title")}</h2>
                    <section>${localizer.localize("login.mfa.error.invalidCode")}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/login/mfa" class="space-y-4" data-mfa-form>
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

                <div class="space-y-2" data-mfa-otp-group>
                    <label for="mfa-otp-code" class="label">${localizer.localize("login.mfa.field.otpCode")}</label>
                    <div class="flex justify-center">
                        <div class="input-otp">
                            <input id="mfa-otp-code"
                                   name="code"
                                   type="text"
                                   inputmode="numeric"
                                   pattern="[0-9]*"
                                   data-filter
                                   maxlength="6"
                                   autocomplete="one-time-code"
                                   required
                                   autofocus
                                   aria-invalid="${hasError ? "true" : null}">
                            <div aria-hidden="true">
                                <div>
                                    <span></span>
                                    <span></span>
                                    <span></span>
                                </div>
                                @template.tag.icon(name = "minus", className = "size-4 shrink-0 text-muted-foreground")
                                <div>
                                    <span></span>
                                    <span></span>
                                    <span></span>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="space-y-2 hidden" data-mfa-recovery-group>
                    <label for="mfa-recovery-code" class="label">${localizer.localize("login.mfa.field.recoveryCode")}</label>
                    <input id="mfa-recovery-code"
                           name="code"
                           type="text"
                           class="input w-full font-mono text-sm tracking-wider"
                           placeholder="${localizer.text("login.mfa.field.recoveryCodePlaceholder")}"
                           maxlength="16"
                           autocomplete="off"
                           disabled
                           aria-invalid="${hasError ? "true" : null}">
                </div>

                <div class="text-center">
                    <button type="button"
                            data-mfa-mode-toggle
                            data-label-recovery="${localizer.text("login.mfa.action.useRecoveryCode")}"
                            data-label-otp="${localizer.text("login.mfa.action.useAuthenticatorCode")}"
                            class="text-xs text-muted-foreground hover:text-foreground underline-offset-4 hover:underline cursor-pointer">
                        ${localizer.localize("login.mfa.action.useRecoveryCode")}
                    </button>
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
