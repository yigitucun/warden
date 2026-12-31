@import java.util.List
@import java.util.Map
@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.credential.application.CredentialService
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param Realm realm
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String csrfParameterName
@param String csrfToken
@param String username = ""
@param String email = ""
@param String firstName = ""
@param String lastName = ""
@param String errorMessage = null
@param List<IdentityProvider> identityProviders = List.of()
@param boolean turnstileRequired = false
@param String turnstileSiteKey = null
@param String turnstileAction = "signup"
@param BotDetectionProvider botProvider = null
@param String altchaChallengeJson = null

!{
    String effectiveRealmBrand = (realmBranding != null && realmBranding.displayName() != null && !realmBranding.displayName().isBlank())
            ? realmBranding.displayName()
            : realmDisplayName;
    Map<String, String> textVars = WardenLocalizer.brandingVars(effectiveRealmBrand, null, null, null);
    String resolvedPageTitle = localizer.brandingText(realmBranding, "signup", "pageTitle", "register.pageTitle", textVars, effectiveRealmBrand);
    String resolvedTitle = localizer.brandingLiteral(realmBranding, "signup", "title", realmDisplayName, textVars);
    String resolvedSubtitle = localizer.brandingText(realmBranding, "signup", "description", "register.subtitle", textVars);
}

@template.layout.auth(
    localizer = localizer,
    title = resolvedPageTitle,
    realmName = realmName,
    branding = realmBranding,
    maxWidthClass = "max-w-md",
    includeTurnstile = turnstileRequired && botProvider == null && turnstileSiteKey != null && !turnstileSiteKey.isBlank(),
    botProvider = turnstileRequired ? botProvider : null,
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            <div class="wb-auth-header space-y-1">
                <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${resolvedTitle}</h1>
                <p class="wb-auth-subtitle text-sm text-muted-foreground">${resolvedSubtitle}</p>
            </div>

            @if(errorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            <div class="wb-auth-methods">
                <form method="post" action="/realms/${realmName}/register" class="wb-auth-primary-method space-y-4">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

                    <div class="space-y-2">
                        <label for="register-username" class="label">
                            ${localizer.brandingText(realmBranding, "signup", "usernameLabel", "admin.users.field.username", textVars)}
                        </label>
                        <input id="register-username"
                               name="username"
                               type="text"
                               value="${username}"
                               class="input w-full"
                               placeholder="${localizer.brandingText(realmBranding, "signup", "usernamePlaceholder", "admin.users.field.usernamePlaceholder", textVars)}"
                               required
                               maxlength="64"
                               autocomplete="username"
                               autofocus>
                    </div>

                    <div class="space-y-2">
                        <label for="register-email" class="label">
                            ${localizer.brandingText(realmBranding, "signup", "emailLabel", "admin.users.field.email", textVars)}
                        </label>
                        <input id="register-email"
                               name="email"
                               type="email"
                               value="${email}"
                               class="input w-full"
                               placeholder="${localizer.brandingText(realmBranding, "signup", "emailPlaceholder", "admin.users.field.emailPlaceholder", textVars)}"
                               required
                               maxlength="254"
                               autocomplete="email">
                    </div>

                    <div class="grid gap-4 sm:grid-cols-2">
                        <div class="space-y-2">
                            <label for="register-first-name" class="label">${localizer.localize("admin.users.field.firstName")}</label>
                            <input id="register-first-name"
                                   name="firstName"
                                   type="text"
                                   value="${firstName}"
                                   class="input w-full"
                                   placeholder="${localizer.text("admin.users.field.firstNamePlaceholder")}"
                                   autocomplete="given-name">
                        </div>
                        <div class="space-y-2">
                            <label for="register-last-name" class="label">${localizer.localize("admin.users.field.lastName")}</label>
                            <input id="register-last-name"
                                   name="lastName"
                                   type="text"
                                   value="${lastName}"
                                   class="input w-full"
                                   placeholder="${localizer.text("admin.users.field.lastNamePlaceholder")}"
                                   autocomplete="family-name">
                        </div>
                    </div>

                    <div class="space-y-2">
                        <label for="register-password" class="label">
                            ${localizer.brandingText(realmBranding, "signup", "passwordLabel", "login.field.password", textVars)}
                        </label>
                        <input id="register-password"
                               name="password"
                               type="password"
                               value=""
                               class="input w-full"
                               placeholder="${localizer.brandingText(realmBranding, "signup", "passwordPlaceholder", "admin.users.field.passwordPlaceholder", textVars)}"
                               aria-describedby="register-password-help"
                               required
                               minlength="${realm.passwordMinLength()}"
                               maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                               autocomplete="new-password">
                        <p id="register-password-help" class="text-xs text-muted-foreground">
                            ${localizer.localize("admin.users.field.newPasswordHelp", realm.passwordMinLength(), CredentialService.MAX_PASSWORD_LENGTH)}
                        </p>
                    </div>

                    <div class="space-y-2">
                        <label for="register-confirm-password" class="label">${localizer.localize("admin.users.field.confirmPassword")}</label>
                        <input id="register-confirm-password"
                               name="confirmPassword"
                               type="password"
                               value=""
                               class="input w-full"
                               placeholder="${localizer.text("admin.users.field.confirmPasswordPlaceholder")}"
                               required
                               minlength="${realm.passwordMinLength()}"
                               maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                               autocomplete="new-password">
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
                        ${localizer.brandingText(realmBranding, "signup", "buttonText", "register.action.submit", textVars)}
                    </button>
                </form>

                @if(!identityProviders.isEmpty())
                    <div class="wb-auth-separator marker text-xs" data-variant="separator">
                        <span>${localizer.brandingText(realmBranding, "signup", "separatorText", "login.divider.orContinueWith", textVars)}</span>
                    </div>

                    <div class="wb-auth-social-methods space-y-2">
                        @for(IdentityProvider provider : identityProviders)
                            !{
                                Map<String, String> connVars = WardenLocalizer.brandingVars(
                                        effectiveRealmBrand, null, null, provider.displayName());
                            }
                            <a href="/realms/${realmName}/broker/${provider.alias()}/login"
                               class="btn w-full"
                               data-variant="outline"
                               data-size="default">
                                @template.tag.icon(name = provider.providerType().iconName(), dataIcon = "inline-start")
                                <span>${localizer.brandingText(realmBranding, "signup", "federatedConnectionButtonText", "login.action.continueWith", connVars, provider.displayName())}</span>
                            </a>
                        @endfor
                    </div>
                @endif
            </div>

            <div class="border-t pt-4 text-center text-sm text-muted-foreground">
                <span>${localizer.brandingText(realmBranding, "signup", "footerText", "register.prompt.haveAccount", textVars)}</span>
                <a href="/realms/${realmName}/login"
                   class="wb-auth-link ms-1 font-medium text-foreground underline-offset-4 hover:underline">
                    ${localizer.brandingText(realmBranding, "signup", "footerLinkText", "register.action.signIn", textVars)}
                </a>
            </div>
        </div>
    `
)
