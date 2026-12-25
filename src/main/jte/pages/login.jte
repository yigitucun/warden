@import java.util.List
@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String csrfHeaderName = "X-CSRF-TOKEN"
@param String csrfParameterName
@param String csrfToken
@param boolean hasError = false
@param boolean emailUnverifiedError = false
@param boolean botCheckError = false
@param boolean connectionDisabledError = false
@param String breachedPasswordWarning = null
@param boolean loggedOut = false
@param boolean registered = false
@param boolean registeredVerifyRequired = false
@param boolean passwordReset = false
@param boolean passwordEnabled = true
@param boolean noConnectionsAvailable = false
@param boolean registrationEnabled = false
@param boolean passwordResetEnabled = false
@param boolean passkeysEnabled = false
@param List<IdentityProvider> identityProviders = List.of()
@param String forwardAuthRedirect = null
@param boolean turnstileRequired = false
@param String turnstileSiteKey = null
@param String turnstileAction = "login"
@param BotDetectionProvider botProvider = null
@param String altchaChallengeJson = null

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("login.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    csrfHeaderName = csrfHeaderName,
    csrfToken = csrfToken,
    includePasskeys = passkeysEnabled,
    includeTurnstile = turnstileRequired && botProvider == null && turnstileSiteKey != null && !turnstileSiteKey.isBlank(),
    botProvider = turnstileRequired ? botProvider : null,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-1">
                <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${realmDisplayName}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("login.subtitle")}</p>
            </div>

            @if(hasError)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("login.error.title")}</h2>
                    <section>
                        @if(botCheckError)
                            ${localizer.localize("attackProtection.botCheck.failed")}
                        @elseif(emailUnverifiedError)
                            ${localizer.localize("login.error.emailNotVerified")}
                        @elseif(connectionDisabledError)
                            ${localizer.localize("login.error.connectionDisabled")}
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

            @if(noConnectionsAvailable)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("login.error.noConnectionsTitle")}</h2>
                    <section>${localizer.localize("login.error.noConnectionsAvailable")}</section>
                </div>
            @else
                @if(passwordEnabled)
                    <form method="post" action="/realms/${realmName}/login" class="space-y-4">
                        <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                        @if(forwardAuthRedirect != null && !forwardAuthRedirect.isBlank())
                            <input type="hidden" name="rd" value="${forwardAuthRedirect}">
                        @endif
                        <div class="space-y-2">
                            <label for="username" class="label">${localizer.localize("login.field.username")}</label>
                            <input id="username"
                                   name="username"
                                   type="text"
                                   class="input w-full"
                                   placeholder="${localizer.text("login.field.usernamePlaceholder")}"
                                   required
                                   autocomplete="username"
                                   autofocus>
                        </div>
                        <div class="space-y-2">
                            <div class="flex items-center justify-between gap-2">
                                <label for="password" class="label">${localizer.localize("login.field.password")}</label>
                                @if(passwordResetEnabled)
                                    <a href="/realms/${realmName}/forgot-password"
                                       class="text-xs text-muted-foreground hover:text-foreground underline-offset-4 hover:underline">
                                        ${localizer.localize("login.action.forgotPassword")}
                                    </a>
                                @endif
                            </div>
                            <input id="password"
                                   name="password"
                                   type="password"
                                   class="input w-full"
                                   placeholder="${localizer.text("login.field.passwordPlaceholder")}"
                                   required
                                   autocomplete="current-password">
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
                            ${localizer.localize("login.action.signIn")}
                        </button>
                    </form>
                @endif

                @if(passkeysEnabled || !identityProviders.isEmpty())
                    <div class="space-y-4">
                        @if(passwordEnabled)
                            <div class="marker text-xs" data-variant="separator">
                                <span>${localizer.localize("login.divider.orContinueWith")}</span>
                            </div>
                        @endif

                        <div class="space-y-2">
                            @if(passkeysEnabled)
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
                            @endif
                            @for(IdentityProvider provider : identityProviders)
                                <a href="/realms/${realmName}/broker/${provider.alias()}/login"
                                   class="btn w-full"
                                   data-variant="outline"
                                   data-size="default">
                                    @template.tag.icon(name = provider.providerType().iconName(), dataIcon = "inline-start")
                                    <span>${localizer.localize("login.action.continueWith", provider.displayName())}</span>
                                </a>
                            @endfor
                        </div>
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
                @endif
            @endif
        </div>
    `
)
