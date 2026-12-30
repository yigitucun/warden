@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String csrfHeaderName = "X-CSRF-TOKEN"
@param String csrfParameterName
@param String csrfToken
@param String identifier = ""
@param boolean hasError = false
@param boolean identifierRequiredError = false
@param boolean emailUnverifiedError = false
@param boolean botCheckError = false
@param boolean connectionDisabledError = false
@param boolean organizationAccessDeniedError = false
@param String breachedPasswordWarning = null
@param boolean loggedOut = false
@param boolean registered = false
@param boolean registeredVerifyRequired = false
@param boolean passwordReset = false
@param boolean emailVerificationCodeEnabled = false
@param boolean passkeysEnabled = false
@param boolean showOrgDiscoveryLink = false
@param boolean registrationEnabled = false
@param boolean waitlistEnabled = false
@param String forwardAuthRedirect = null

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("login.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    csrfHeaderName = csrfHeaderName,
    csrfToken = csrfToken,
    includePasskeys = passkeysEnabled,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-1">
                <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${realmDisplayName}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("login.hrd.identifier.subtitle")}</p>
            </div>

            @if(hasError)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("login.error.title")}</h2>
                    <section>
                        @if(identifierRequiredError)
                            ${localizer.localize("login.hrd.error.identifierRequired")}
                        @elseif(botCheckError)
                            ${localizer.localize("attackProtection.botCheck.failed")}
                        @elseif(emailUnverifiedError)
                            ${localizer.localize("login.error.emailNotVerified")}
                        @elseif(connectionDisabledError)
                            ${localizer.localize("login.error.connectionDisabled")}
                        @elseif(organizationAccessDeniedError)
                            ${localizer.localize("login.org.error.notFoundOrUnavailable")}
                        @else
                            ${localizer.localize("login.error.invalidCredentials")}
                        @endif
                    </section>
                </div>
            @endif
            @if(breachedPasswordWarning != null && !breachedPasswordWarning.isBlank())
                <div role="alert" class="alert">
                    @template.tag.icon(name = "alert-triangle")
                    <h2>${localizer.localize("attackProtection.hibp.warningTitle")}</h2>
                    <section>${breachedPasswordWarning}</section>
                </div>
            @endif
            @if(loggedOut)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("login.status.title")}</h2>
                    <section>${localizer.localize("login.status.loggedOut")}</section>
                </div>
            @endif
            @if(registered)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                    <section>
                        @if(registeredVerifyRequired)
                            ${localizer.localize("login.status.registeredVerify")}
                            @if(emailVerificationCodeEnabled)
                                <a href="/realms/${realmName}/verify-email/code"
                                   class="ms-1 font-medium underline underline-offset-4">
                                    ${localizer.localize("verifyEmail.code.action.enterCode")}
                                </a>
                            @endif
                        @else
                            ${localizer.localize("login.status.registered")}
                        @endif
                    </section>
                </div>
            @endif
            @if(passwordReset)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                    <section>${localizer.localize("login.status.passwordReset")}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/login/discover" class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                @if(forwardAuthRedirect != null && !forwardAuthRedirect.isBlank())
                    <input type="hidden" name="rd" value="${forwardAuthRedirect}">
                @endif
                <div class="space-y-2">
                    <label for="identifier" class="label">${localizer.localize("login.hrd.field.identifier")}</label>
                    <input id="identifier"
                           name="identifier"
                           type="text"
                           value="${identifier}"
                           class="input w-full"
                           placeholder="${localizer.text("login.hrd.field.identifierPlaceholder")}"
                           maxlength="254"
                           required
                           autocomplete="username"
                           autofocus>
                </div>
                <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("login.hrd.action.continue")}
                </button>
            </form>

            @if(passkeysEnabled)
                <div class="space-y-4">
                    <div class="marker text-xs" data-variant="separator">
                        <span>${localizer.localize("login.divider.orContinueWith")}</span>
                    </div>
                    <div data-passkey-login
                         data-options-url="/realms/${realmName}/login/passkey/options"
                         data-verify-url="/realms/${realmName}/login/passkey/verify"
                         data-forward-auth-rd="${forwardAuthRedirect != null ? forwardAuthRedirect : ""}"
                         data-msg-unsupported="${localizer.text("passkey.error.unsupported")}"
                         data-msg-cancelled="${localizer.text("passkey.error.cancelled")}"
                         data-msg-failed="${localizer.text("passkey.error.loginFailed")}"
                         data-msg-rate-limit="${localizer.text("passkey.error.rateLimited")}"
                         class="space-y-2">
                        <button type="button"
                                data-passkey-login-btn
                                class="btn w-full"
                                data-variant="outline"
                                data-size="default">
                            @template.tag.icon(name = "keys", dataIcon = "inline-start")
                            <span>${localizer.localize("login.action.signInWithPasskey")}</span>
                        </button>
                        <div data-passkey-feedback class="hidden"></div>
                    </div>
                </div>
            @endif

            @if(showOrgDiscoveryLink)
                <div class="border-t pt-4">
                    <a href="/realms/${realmName}/login/organization"
                       class="btn w-full"
                       data-variant="outline"
                       data-size="default">
                        @template.tag.icon(name = "building-2", dataIcon = "inline-start")
                        <span>${localizer.localize("login.org.action.signInWithOrg")}</span>
                    </a>
                </div>
            @endif

            @if(registrationEnabled)
                <div class="border-t pt-4 text-center text-sm text-muted-foreground">
                    <span>${localizer.localize("login.prompt.noAccount")}</span>
                    <a href="/realms/${realmName}/register"
                       class="ms-1 font-medium text-foreground underline-offset-4 hover:underline">
                        ${localizer.localize("login.action.createAccount")}
                    </a>
                </div>
            @elseif(waitlistEnabled)
                <div class="border-t pt-4 text-center text-sm text-muted-foreground">
                    <span>${localizer.localize("login.prompt.waitlist")}</span>
                    <a href="/realms/${realmName}/waitlist"
                       class="ms-1 font-medium text-foreground underline-offset-4 hover:underline">
                        ${localizer.localize("login.action.joinWaitlist")}
                    </a>
                </div>
            @endif
        </div>
    `
)
