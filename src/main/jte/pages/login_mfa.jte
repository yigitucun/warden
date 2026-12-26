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
@param String activeFactor = "totp"
@param boolean totpAvailable = true
@param boolean emailAvailable = false
@param String maskedEmail = ""
@param int emailCodeLength = 6
@param int emailCodeLifetimeMinutes = 5
@param long resendCooldownSeconds = 0
@param boolean emailSent = false
@param boolean emailCooldown = false
@param boolean emailDeliveryError = false

!{
    boolean isEmailFactor = "email".equals(activeFactor) && emailAvailable;
    boolean showFactorSwitcher = totpAvailable && emailAvailable;
}

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("login.mfa.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    includeMfaOtp = !isEmailFactor,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-1">
                <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${realmDisplayName}</h1>
                @if(isEmailFactor)
                    <p class="text-sm text-muted-foreground">${localizer.localize("login.mfa.email.subtitle", emailCodeLength, maskedEmail)}</p>
                @else
                    <p class="text-sm text-muted-foreground">${localizer.localize("login.mfa.subtitle", username)}</p>
                @endif
            </div>

            @if(showFactorSwitcher)
                <nav aria-label="${localizer.text("login.mfa.switcher.label")}" class="tabs w-full" data-variant="segmented">
                    <a href="/realms/${realmName}/login/mfa?factor=totp"
                       class="flex-1 justify-center text-xs ${!isEmailFactor ? "font-medium" : ""}"
                       aria-current="${!isEmailFactor ? "page" : null}">
                        ${localizer.localize("login.mfa.switcher.totp")}
                    </a>
                    <a href="/realms/${realmName}/login/mfa?factor=email"
                       class="flex-1 justify-center text-xs ${isEmailFactor ? "font-medium" : ""}"
                       aria-current="${isEmailFactor ? "page" : null}">
                        ${localizer.localize("login.mfa.switcher.email")}
                    </a>
                </nav>
            @endif

            @if(hasError)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("login.mfa.error.title")}</h2>
                    @if(isEmailFactor)
                        <section>${localizer.localize("login.mfa.email.error.invalidCode")}</section>
                    @else
                        <section>${localizer.localize("login.mfa.error.invalidCode")}</section>
                    @endif
                </div>
            @endif

            @if(isEmailFactor && emailDeliveryError)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${localizer.localize("login.mfa.email.error.deliveryFailed")}</section>
                </div>
            @elseif(isEmailFactor && emailCooldown)
                <div role="alert" class="alert">
                    @template.tag.icon(name = "info")
                    <h2>${localizer.localize("login.mfa.email.cooldown.title")}</h2>
                    <section>${localizer.localize("login.mfa.email.cooldown.message", resendCooldownSeconds)}</section>
                </div>
            @elseif(isEmailFactor && emailSent)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("login.mfa.email.sent.title")}</h2>
                    <section>${localizer.localize("login.mfa.email.sent.message", maskedEmail, emailCodeLifetimeMinutes)}</section>
                </div>
            @endif

            @if(isEmailFactor)
                <form method="post" action="/realms/${realmName}/login/mfa" class="space-y-4">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    <input type="hidden" name="factor" value="email">

                    <div class="space-y-2">
                        <label for="mfa-email-code" class="label">${localizer.localize("login.mfa.email.field.code")}</label>
                        <input id="mfa-email-code"
                               name="code"
                               type="text"
                               inputmode="numeric"
                               pattern="[0-9]{${emailCodeLength}}"
                               minlength="${emailCodeLength}"
                               maxlength="${emailCodeLength}"
                               autocomplete="one-time-code"
                               required
                               autofocus
                               placeholder="${"0".repeat(emailCodeLength)}"
                               aria-invalid="${hasError ? "true" : null}"
                               class="input w-full text-center font-mono text-lg tracking-[0.35em] tabular-nums">
                        <p class="text-xs text-muted-foreground text-center tabular-nums">
                            ${localizer.localize("login.mfa.email.field.codeHelp", emailCodeLength, emailCodeLifetimeMinutes)}
                        </p>
                    </div>

                    <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                        ${localizer.localize("login.mfa.action.verify")}
                    </button>
                </form>

                <form method="post" action="/realms/${realmName}/login/mfa/email/send" class="text-center">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    <button type="submit"
                            class="text-xs text-muted-foreground hover:text-foreground underline-offset-4 hover:underline cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                            data-resend-cooldown="${resendCooldownSeconds}"
                            data-resend-label="${localizer.text("login.mfa.email.action.resend")}"
                            data-resend-wait-label="${localizer.text("login.mfa.email.action.resendWait")}"
                            disabled="${resendCooldownSeconds > 0}">
                        @if(resendCooldownSeconds > 0)
                            ${localizer.localize("login.mfa.email.action.resendWait", resendCooldownSeconds)}
                        @else
                            ${localizer.localize("login.mfa.email.action.resend")}
                        @endif
                    </button>
                </form>
            @else
                <form method="post" action="/realms/${realmName}/login/mfa" class="space-y-4" data-mfa-form>
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    <input type="hidden" name="factor" value="totp">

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
            @endif

            <div class="border-t pt-4 text-center">
                <a href="/realms/${realmName}/login"
                   class="text-sm font-medium text-foreground underline-offset-4 hover:underline">
                    ${localizer.localize("login.mfa.action.backToLogin")}
                </a>
            </div>
        </div>
    `
)
