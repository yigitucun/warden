@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.credential.application.CredentialService
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param boolean valid = false
@param Realm realm
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String csrfParameterName = ""
@param String csrfToken = ""
@param String token = ""
@param String email = ""
@param String username = ""
@param String firstName = ""
@param String lastName = ""
@param String clientName = null
@param String errorTitle = null
@param String errorMessage = null
@param boolean turnstileRequired = false
@param String turnstileSiteKey = null
@param String turnstileAction = "signup"
@param BotDetectionProvider botProvider = null
@param String altchaChallengeJson = null

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("invitation.accept.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    maxWidthClass = "max-w-md",
    csrfToken = csrfToken,
    includeTurnstile = valid && turnstileRequired && botProvider == null && turnstileSiteKey != null && !turnstileSiteKey.isBlank(),
    botProvider = (valid && turnstileRequired) ? botProvider : null,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            @if(!valid)
                <div class="space-y-1">
                    <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${realmDisplayName}</h1>
                </div>

                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${errorTitle != null && !errorTitle.isBlank() ? errorTitle : localizer.text("invitation.accept.error.invalidTitle")}</h2>
                    <section>${errorMessage != null && !errorMessage.isBlank() ? errorMessage : localizer.text("invitation.accept.error.invalidDescription")}</section>
                </div>

                <a href="/realms/${realmName}/login" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("invitation.accept.action.goToLogin")}
                </a>
            @else
                <div class="space-y-1">
                    <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${localizer.localize("invitation.accept.title")}</h1>
                    @if(clientName != null && !clientName.isBlank())
                        <p class="text-sm text-muted-foreground">${localizer.localize("invitation.accept.subtitleWithClient", realmDisplayName, clientName)}</p>
                    @else
                        <p class="text-sm text-muted-foreground">${localizer.localize("invitation.accept.subtitle", realmDisplayName)}</p>
                    @endif
                </div>

                @if(errorMessage != null && !errorMessage.isBlank())
                    <div role="alert" class="alert" data-variant="destructive">
                        @template.tag.icon(name = "alert-circle")
                        <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                        <section>${errorMessage}</section>
                    </div>
                @endif

                <form method="post" action="/realms/${realmName}/invitations/accept" class="space-y-4">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    <input type="hidden" name="token" value="${token}">

                    <div class="space-y-2">
                        <label for="invite-email" class="label">${localizer.localize("admin.users.field.email")}</label>
                        <input id="invite-email"
                               type="email"
                               value="${email}"
                               class="input w-full bg-muted/50 text-muted-foreground"
                               readonly
                               aria-readonly="true">
                    </div>

                    <div class="space-y-2">
                        <label for="invite-username" class="label">${localizer.localize("admin.users.field.username")}</label>
                        <input id="invite-username"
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

                    <div class="grid gap-4 sm:grid-cols-2">
                        <div class="space-y-2">
                            <label for="invite-first-name" class="label">${localizer.localize("admin.users.field.firstName")}</label>
                            <input id="invite-first-name"
                                   name="firstName"
                                   type="text"
                                   value="${firstName}"
                                   class="input w-full"
                                   placeholder="${localizer.text("admin.users.field.firstNamePlaceholder")}"
                                   autocomplete="given-name">
                        </div>
                        <div class="space-y-2">
                            <label for="invite-last-name" class="label">${localizer.localize("admin.users.field.lastName")}</label>
                            <input id="invite-last-name"
                                   name="lastName"
                                   type="text"
                                   value="${lastName}"
                                   class="input w-full"
                                   placeholder="${localizer.text("admin.users.field.lastNamePlaceholder")}"
                                   autocomplete="family-name">
                        </div>
                    </div>

                    <div class="space-y-2">
                        <label for="invite-password" class="label">${localizer.localize("login.field.password")}</label>
                        <input id="invite-password"
                               name="password"
                               type="password"
                               value=""
                               class="input w-full"
                               placeholder="${localizer.text("admin.users.field.passwordPlaceholder")}"
                               aria-describedby="invite-password-help"
                               required
                               minlength="${realm.passwordMinLength()}"
                               maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                               autocomplete="new-password">
                        <p id="invite-password-help" class="text-xs text-muted-foreground">
                            ${localizer.localize("admin.users.field.newPasswordHelp", realm.passwordMinLength(), CredentialService.MAX_PASSWORD_LENGTH)}
                        </p>
                    </div>

                    <div class="space-y-2">
                        <label for="invite-confirm-password" class="label">${localizer.localize("admin.users.field.confirmPassword")}</label>
                        <input id="invite-confirm-password"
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
                        ${localizer.localize("invitation.accept.action.submit")}
                    </button>
                </form>

                <div class="border-t pt-4 text-center text-sm text-muted-foreground">
                    <span>${localizer.localize("register.prompt.haveAccount")}</span>
                    <a href="/realms/${realmName}/login"
                       class="ms-1 font-medium text-foreground underline-offset-4 hover:underline">
                        ${localizer.localize("register.action.signIn")}
                    </a>
                </div>
            @endif
        </div>
    `
)
