@import java.util.List
@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.organization.application.DiscoveredIdentityProvider
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String csrfHeaderName = "X-CSRF-TOKEN"
@param String csrfParameterName
@param String csrfToken
@param String identifier
@param boolean orgChooser = false
@param Organization activeOrganization = null
@param String orgBrandingCssUrl = null
@param String orgDisplayName = null
@param String orgLogoUrl = null
@param List<DiscoveredIdentityProvider> discoveredProviders = List.of()
@param List<IdentityProvider> identityProviders = List.of()
@param boolean passwordEnabled = true
@param boolean passkeysEnabled = false
@param boolean passwordlessEmailEnabled = false
@param boolean passwordResetEnabled = false
@param boolean noConnectionsAvailable = false
@param boolean hasError = false
@param boolean emailUnverifiedError = false
@param boolean botCheckError = false
@param boolean connectionDisabledError = false
@param boolean organizationAccessDeniedError = false
@param String breachedPasswordWarning = null
@param String forwardAuthRedirect = null
@param boolean turnstileRequired = false
@param String turnstileSiteKey = null
@param String turnstileAction = "login"
@param BotDetectionProvider botProvider = null
@param String altchaChallengeJson = null

!{
    String effectiveOrgName = activeOrganization != null
            ? ((orgDisplayName != null && !orgDisplayName.isBlank())
                    ? orgDisplayName
                    : ((activeOrganization.displayName() != null && !activeOrganization.displayName().isBlank())
                            ? activeOrganization.displayName()
                            : activeOrganization.name()))
            : null;
}

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("login.pageTitle", effectiveOrgName != null ? effectiveOrgName : (realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName)),
    realmName = realmName,
    branding = realmBranding,
    orgBrandingCssUrl = orgBrandingCssUrl,
    orgDisplayName = orgDisplayName,
    orgLogoUrl = orgLogoUrl,
    csrfHeaderName = csrfHeaderName,
    csrfToken = csrfToken,
    includePasskeys = passkeysEnabled,
    includeTurnstile = turnstileRequired && botProvider == null && turnstileSiteKey != null && !turnstileSiteKey.isBlank(),
    botProvider = turnstileRequired ? botProvider : null,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-1">
                <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">
                    ${effectiveOrgName != null ? effectiveOrgName : realmDisplayName}
                </h1>
                <p class="text-sm text-muted-foreground">
                    @if(orgChooser && effectiveOrgName != null)
                        ${localizer.localize("login.hrd.chooser.subtitle", effectiveOrgName)}
                    @else
                        ${localizer.localize("login.hrd.credentials.subtitle")}
                    @endif
                </p>
            </div>

            <div class="rounded-lg border border-border bg-muted/40 px-3 py-2 flex items-center justify-between gap-2 text-sm">
                <div class="flex items-center gap-2 min-w-0">
                    @template.tag.icon(name = "user", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="font-medium text-foreground truncate">${identifier}</span>
                </div>
                <form method="post" action="/realms/${realmName}/login/discover/reset" class="inline shrink-0">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    @if(forwardAuthRedirect != null && !forwardAuthRedirect.isBlank())
                        <input type="hidden" name="rd" value="${forwardAuthRedirect}">
                    @endif
                    <button type="submit"
                            class="text-xs font-medium text-muted-foreground hover:text-foreground underline-offset-4 hover:underline bg-transparent border-0 p-0 cursor-pointer">
                        ${localizer.localize("login.hrd.action.change")}
                    </button>
                </form>
            </div>

            @if(activeOrganization != null && effectiveOrgName != null)
                <div class="rounded-lg border border-border bg-muted/40 px-3 py-2 flex items-center gap-2 text-xs">
                    @template.tag.icon(name = "building-2", className = "size-4 shrink-0 text-foreground/80")
                    <span class="text-foreground font-medium truncate">
                        ${localizer.localize("login.org.signingInTo", effectiveOrgName)}
                    </span>
                </div>
            @endif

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

            @if(noConnectionsAvailable)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("login.error.noConnectionsTitle")}</h2>
                    <section>${localizer.localize("login.error.noConnectionsAvailable")}</section>
                </div>
            @elseif(orgChooser)
                @if(!discoveredProviders.isEmpty())
                    <div class="space-y-2">
                        @for(DiscoveredIdentityProvider provider : discoveredProviders)
                            <a href="/realms/${realmName}/broker/${provider.alias()}/login"
                               class="btn w-full"
                               data-variant="outline"
                               data-size="default">
                                @template.tag.icon(name = provider.iconName(), dataIcon = "inline-start")
                                <span>${localizer.localize("login.action.continueWith", provider.displayName())}</span>
                            </a>
                        @endfor
                    </div>
                @endif

                @if(passwordEnabled || passkeysEnabled)
                    <div class="marker text-xs" data-variant="separator">
                        <span>${localizer.localize("login.divider.orContinueWith")}</span>
                    </div>
                @endif

                @if(passwordEnabled)
                    <form method="post" action="/realms/${realmName}/login" class="space-y-4">
                        <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                        <input type="hidden" name="username" value="${identifier}">
                        @if(forwardAuthRedirect != null && !forwardAuthRedirect.isBlank())
                            <input type="hidden" name="rd" value="${forwardAuthRedirect}">
                        @endif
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
            @else
                @if(passwordEnabled)
                    <form method="post" action="/realms/${realmName}/login" class="space-y-4">
                        <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                        <input type="hidden" name="username" value="${identifier}">
                        @if(forwardAuthRedirect != null && !forwardAuthRedirect.isBlank())
                            <input type="hidden" name="rd" value="${forwardAuthRedirect}">
                        @endif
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
                                   autocomplete="current-password"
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
                            ${localizer.localize("login.action.signIn")}
                        </button>
                    </form>
                @endif

                @if(passwordlessEmailEnabled || passkeysEnabled || !identityProviders.isEmpty())
                    <div class="space-y-4">
                        @if(passwordEnabled)
                            <div class="marker text-xs" data-variant="separator">
                                <span>${localizer.localize("login.divider.orContinueWith")}</span>
                            </div>
                        @endif
                        <div class="space-y-2">
                            @if(passwordlessEmailEnabled)
                                <a href="/realms/${realmName}/login/email"
                                   class="btn w-full"
                                   data-variant="outline"
                                   data-size="default">
                                    @template.tag.icon(name = "mail", dataIcon = "inline-start")
                                    <span>${localizer.localize("login.action.signInWithEmail")}</span>
                                </a>
                            @endif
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
                                    @template.tag.icon(name = provider.iconName(), dataIcon = "inline-start")
                                    <span>${localizer.localize("login.action.continueWith", provider.displayName())}</span>
                                </a>
                            @endfor
                        </div>
                    </div>
                @endif
            @endif

            <div class="border-t pt-4 text-center">
                <form method="post" action="/realms/${realmName}/login/discover/reset" class="inline">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    @if(forwardAuthRedirect != null && !forwardAuthRedirect.isBlank())
                        <input type="hidden" name="rd" value="${forwardAuthRedirect}">
                    @endif
                    <button type="submit"
                            class="text-sm font-medium text-muted-foreground hover:text-foreground underline-offset-4 hover:underline bg-transparent border-0 p-0 cursor-pointer">
                        ${localizer.localize("login.hrd.action.useDifferentAccount")}
                    </button>
                </form>
            </div>
        </div>
    `
)
