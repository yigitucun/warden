@import java.util.List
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

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("register.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    maxWidthClass = "max-w-md",
    includeTurnstile = turnstileRequired && turnstileSiteKey != null && !turnstileSiteKey.isBlank(),
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-1">
                <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${realmDisplayName}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("register.subtitle")}</p>
            </div>

            @if(errorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/register" class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

                <div class="space-y-2">
                    <label for="register-username" class="label">${localizer.localize("admin.users.field.username")}</label>
                    <input id="register-username"
                           name="username"
                           type="text"
                           value="${username}"
                           class="input w-full"
                           placeholder="${localizer.text("admin.users.field.usernamePlaceholder")}"
                           required
                           maxlength="64"
                           autocomplete="username"
                           autofocus>
                </div>

                <div class="space-y-2">
                    <label for="register-email" class="label">${localizer.localize("admin.users.field.email")}</label>
                    <input id="register-email"
                           name="email"
                           type="email"
                           value="${email}"
                           class="input w-full"
                           placeholder="${localizer.text("admin.users.field.emailPlaceholder")}"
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
                    <label for="register-password" class="label">${localizer.localize("login.field.password")}</label>
                    <input id="register-password"
                           name="password"
                           type="password"
                           value=""
                           class="input w-full"
                           placeholder="${localizer.text("admin.users.field.passwordPlaceholder")}"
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

                @if(turnstileRequired && turnstileSiteKey != null && !turnstileSiteKey.isBlank())
                    <div class="flex justify-center pt-1">
                        <div class="cf-turnstile"
                             data-sitekey="${turnstileSiteKey}"
                             data-action="${turnstileAction}"
                             data-theme="auto"
                             data-warden-turnstile="true"></div>
                    </div>
                @endif

                <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("register.action.submit")}
                </button>
            </form>

            @if(!identityProviders.isEmpty())
                <div class="space-y-4">
                    <div class="relative">
                        <div class="absolute inset-0 flex items-center" aria-hidden="true">
                            <span class="w-full border-t"></span>
                        </div>
                        <div class="relative flex justify-center text-xs">
                            <span class="bg-card px-2 text-muted-foreground">${localizer.localize("login.divider.orContinueWith")}</span>
                        </div>
                    </div>

                    <div class="space-y-2">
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

            <div class="border-t pt-4 text-center text-sm text-muted-foreground">
                <span>${localizer.localize("register.prompt.haveAccount")}</span>
                <a href="/realms/${realmName}/login"
                   class="ms-1 font-medium text-foreground underline-offset-4 hover:underline">
                    ${localizer.localize("register.action.signIn")}
                </a>
            </div>
        </div>
    `
)
