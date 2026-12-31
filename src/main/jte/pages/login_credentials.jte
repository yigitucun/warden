@import java.util.List
@import java.util.Map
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
    String effectiveRealmBrand = (realmBranding != null && realmBranding.displayName() != null && !realmBranding.displayName().isBlank())
            ? realmBranding.displayName()
            : realmDisplayName;
    String pageTitleTarget = effectiveOrgName != null ? effectiveOrgName : effectiveRealmBrand;
    Map<String, String> textVars = WardenLocalizer.brandingVars(effectiveRealmBrand, null, effectiveOrgName, null);
    String resolvedPageTitle = localizer.brandingText(realmBranding, "login", "pageTitle", "login.pageTitle", textVars, pageTitleTarget);
    String resolvedTitle = localizer.brandingLiteral(realmBranding, "login", "title", effectiveOrgName != null ? effectiveOrgName : realmDisplayName, textVars);
    String resolvedSubtitle = (orgChooser && effectiveOrgName != null)
            ? localizer.brandingText(realmBranding, "login", "description", "login.hrd.chooser.subtitle", textVars, effectiveOrgName)
            : localizer.brandingText(realmBranding, "login", "description", "login.hrd.credentials.subtitle", textVars);
}

@template.layout.auth(
    localizer = localizer,
    title = resolvedPageTitle,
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
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            <div class="wb-auth-header space-y-1">
                <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${resolvedTitle}</h1>
                <p class="wb-auth-subtitle text-sm text-muted-foreground">${resolvedSubtitle}</p>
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
                            !{
                                Map<String, String> connVars = WardenLocalizer.brandingVars(
                                        effectiveRealmBrand, null, effectiveOrgName, provider.displayName());
                            }
                            <a href="/realms/${realmName}/broker/${provider.alias()}/login"
                               class="btn w-full"
                               data-variant="outline"
                               data-size="default">
                                @template.tag.icon(name = provider.iconName(), dataIcon = "inline-start")
                                <span>${localizer.brandingText(realmBranding, "login", "federatedConnectionButtonText", "login.action.continueWith", connVars, provider.displayName())}</span>
                            </a>
                        @endfor
                    </div>
                @endif

                @if(passwordEnabled || passkeysEnabled)
                    <div class="marker text-xs" data-variant="separator">
                        <span>${localizer.brandingText(realmBranding, "login", "separatorText", "login.divider.orContinueWith", textVars)}</span>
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
                                <label for="password" class="label">
                                    ${localizer.brandingText(realmBranding, "login", "passwordLabel", "login.field.password", textVars)}
                                </label>
                                @if(passwordResetEnabled)
                                    <a href="/realms/${realmName}/forgot-password"
                                       class="wb-auth-link text-xs text-muted-foreground hover:text-foreground underline-offset-4 hover:underline">
                                        ${localizer.brandingText(realmBranding, "login", "forgotPasswordText", "login.action.forgotPassword", textVars)}
                                    </a>
                                @endif
                            </div>
                            <input id="password"
                                   name="password"
                                   type="password"
                                   class="input w-full"
                                   placeholder="${localizer.brandingText(realmBranding, "login", "passwordPlaceholder", "login.field.passwordPlaceholder", textVars)}"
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
                            ${localizer.brandingText(realmBranding, "login", "buttonText", "login.action.signIn", textVars)}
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
                            <span>${localizer.brandingTextWithSecondaryScreen(realmBranding, "passkey", "buttonText", "login", "passkeyButtonText", "login.action.signInWithPasskey", textVars)}</span>
                        </button>
                        <div data-passkey-feedback class="hidden"></div>
                    </div>
                @endif
            @else
                <div class="wb-auth-methods">
                    @if(passwordEnabled)
                        <form method="post" action="/realms/${realmName}/login" class="wb-auth-primary-method space-y-4">
                            <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                            <input type="hidden" name="username" value="${identifier}">
                            @if(forwardAuthRedirect != null && !forwardAuthRedirect.isBlank())
                                <input type="hidden" name="rd" value="${forwardAuthRedirect}">
                            @endif
                            <div class="space-y-2">
                                <div class="flex items-center justify-between gap-2">
                                    <label for="password" class="label">
                                        ${localizer.brandingText(realmBranding, "login", "passwordLabel", "login.field.password", textVars)}
                                    </label>
                                    @if(passwordResetEnabled)
                                        <a href="/realms/${realmName}/forgot-password"
                                           class="wb-auth-link text-xs text-muted-foreground hover:text-foreground underline-offset-4 hover:underline">
                                            ${localizer.brandingText(realmBranding, "login", "forgotPasswordText", "login.action.forgotPassword", textVars)}
                                        </a>
                                    @endif
                                </div>
                                <input id="password"
                                       name="password"
                                       type="password"
                                       class="input w-full"
                                       placeholder="${localizer.brandingText(realmBranding, "login", "passwordPlaceholder", "login.field.passwordPlaceholder", textVars)}"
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
                                ${localizer.brandingText(realmBranding, "login", "buttonText", "login.action.signIn", textVars)}
                            </button>
                        </form>
                    @endif

                    @if(passwordlessEmailEnabled || passkeysEnabled || !identityProviders.isEmpty())
                        @if(passwordEnabled)
                            <div class="wb-auth-separator marker text-xs" data-variant="separator">
                                <span>${localizer.brandingText(realmBranding, "login", "separatorText", "login.divider.orContinueWith", textVars)}</span>
                            </div>
                        @endif
                        <div class="wb-auth-social-methods space-y-2">
                            @if(passwordlessEmailEnabled)
                                <a href="/realms/${realmName}/login/email"
                                   class="btn w-full"
                                   data-variant="outline"
                                   data-size="default">
                                    @template.tag.icon(name = "mail", dataIcon = "inline-start")
                                    <span>${localizer.brandingText(realmBranding, "login", "passwordlessButtonText", "login.action.signInWithEmail", textVars)}</span>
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
                                        <span>${localizer.brandingTextWithSecondaryScreen(realmBranding, "passkey", "buttonText", "login", "passkeyButtonText", "login.action.signInWithPasskey", textVars)}</span>
                                    </button>
                                    <div data-passkey-feedback class="hidden"></div>
                                </div>
                            @endif
                            @for(IdentityProvider provider : identityProviders)
                                !{
                                    Map<String, String> connVars = WardenLocalizer.brandingVars(
                                            effectiveRealmBrand, null, effectiveOrgName, provider.displayName());
                                }
                                <a href="/realms/${realmName}/broker/${provider.alias()}/login"
                                   class="btn w-full"
                                   data-variant="outline"
                                   data-size="default">
                                    @template.tag.icon(name = provider.iconName(), dataIcon = "inline-start")
                                    <span>${localizer.brandingText(realmBranding, "login", "federatedConnectionButtonText", "login.action.continueWith", connVars, provider.displayName())}</span>
                                </a>
                            @endfor
                        </div>
                    @endif
                </div>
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
