@import java.util.List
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
@param boolean isOrganizationInvitation = false
@param String organizationPublicId = null
@param String organizationName = null
@param String organizationDisplayName = null
@param String organizationLogoUrl = null
@param List<String> assignedRoleNames = List.of()
@param boolean existingAccount = false
@param String authenticatedUsername = null
@param String connectionKey = null

!{
    String effectiveOrgName = (organizationDisplayName != null && !organizationDisplayName.isBlank())
            ? organizationDisplayName
            : (organizationName != null && !organizationName.isBlank() ? organizationName : null);
    String effectiveRealmBrand = localizer.effectiveBrandName(realmBranding, realmDisplayName);
    String pageTitleTarget = isOrganizationInvitation
            ? localizer.effectiveBrandName(realmBranding, realmDisplayName, effectiveOrgName)
            : effectiveRealmBrand;
}

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("invitation.accept.pageTitle", pageTitleTarget),
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    branding = realmBranding,
    orgBrandingCssUrl = (isOrganizationInvitation && organizationPublicId != null && !organizationPublicId.isBlank())
            ? ("/realms/" + realmName + "/organizations/" + organizationPublicId + "/branding.css")
            : null,
    orgDisplayName = isOrganizationInvitation ? effectiveOrgName : null,
    orgLogoUrl = isOrganizationInvitation ? organizationLogoUrl : null,
    maxWidthClass = "max-w-md",
    csrfToken = csrfToken,
    includeTurnstile = valid && turnstileRequired && botProvider == null && turnstileSiteKey != null && !turnstileSiteKey.isBlank(),
    botProvider = (valid && turnstileRequired) ? botProvider : null,
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            @if(!valid)
                <div class="wb-auth-header space-y-1">
                    <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${effectiveRealmBrand}</h1>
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
                <div class="space-y-2">
                    <div class="wb-auth-header space-y-1">
                        @if(isOrganizationInvitation && effectiveOrgName != null)
                            <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${effectiveOrgName}</h1>
                            @if(clientName != null && !clientName.isBlank())
                                <p class="wb-auth-subtitle text-sm text-muted-foreground">${localizer.localize("invitation.accept.org.subtitleWithClient", effectiveOrgName, clientName)}</p>
                            @else
                                <p class="wb-auth-subtitle text-sm text-muted-foreground">${localizer.localize("invitation.accept.org.subtitle", effectiveOrgName)}</p>
                            @endif
                        @else
                            <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${effectiveRealmBrand}</h1>
                            @if(clientName != null && !clientName.isBlank())
                                <p class="wb-auth-subtitle text-sm text-muted-foreground">${localizer.localize("invitation.accept.subtitleWithClient", effectiveRealmBrand, clientName)}</p>
                            @else
                                <p class="wb-auth-subtitle text-sm text-muted-foreground">${localizer.localize("invitation.accept.subtitle", effectiveRealmBrand)}</p>
                            @endif
                        @endif
                    </div>

                    @if(isOrganizationInvitation && !assignedRoleNames.isEmpty())
                        <div class="flex flex-wrap items-center gap-1.5 pt-1">
                            <span class="text-xs text-muted-foreground">${localizer.localize("invitation.accept.org.assignedRoles")}</span>
                            @for(String roleName : assignedRoleNames)
                                <span class="badge" data-variant="secondary">${roleName}</span>
                            @endfor
                        </div>
                    @endif
                </div>

                @if(errorMessage != null && !errorMessage.isBlank())
                    <div role="alert" class="alert" data-variant="destructive">
                        @template.tag.icon(name = "alert-circle")
                        <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                        <section>${errorMessage}</section>
                    </div>
                @endif

                @if(isOrganizationInvitation && existingAccount && authenticatedUsername != null && !authenticatedUsername.isBlank())
                    <div role="status" class="alert" data-variant="success">
                        @template.tag.icon(name = "user-check")
                        <h2>${localizer.localize("invitation.accept.org.existingSignedInTitle")}</h2>
                        <section>${localizer.localize("invitation.accept.org.existingSignedInDescription", authenticatedUsername, effectiveOrgName != null ? effectiveOrgName : effectiveRealmBrand)}</section>
                    </div>

                    <form method="post" action="/realms/${realmName}/invitations/accept" class="space-y-4">
                        <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                        <input type="hidden" name="token" value="${token}">

                        <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                            ${localizer.localize("invitation.accept.org.action.acceptAndJoin", effectiveOrgName != null ? effectiveOrgName : effectiveRealmBrand)}
                        </button>
                    </form>
                @elseif(isOrganizationInvitation && existingAccount)
                    <div role="status" class="alert" data-variant="success">
                        @template.tag.icon(name = "info")
                        <h2>${localizer.localize("invitation.accept.org.existingTitle")}</h2>
                        <section>${localizer.localize("invitation.accept.org.existingDescription")}</section>
                    </div>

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
                            <label for="invite-current-password" class="label">${localizer.localize("invitation.accept.org.field.currentPassword")}</label>
                            <input id="invite-current-password"
                                   name="password"
                                   type="password"
                                   value=""
                                   class="input w-full"
                                   placeholder="${localizer.text("login.field.passwordPlaceholder")}"
                                   required
                                   autocomplete="current-password"
                                   autofocus>
                            <p class="text-xs text-muted-foreground">${localizer.localize("invitation.accept.org.field.currentPasswordHelp")}</p>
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
                            ${localizer.localize("invitation.accept.org.action.confirmAndJoin")}
                        </button>
                    </form>
                @else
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
                @endif

                <div class="border-t pt-4 text-center text-sm text-muted-foreground">
                    <span>${localizer.localize("register.prompt.haveAccount")}</span>
                    <a href="/realms/${realmName}/login"
                       class="wb-auth-link ms-1 font-medium text-foreground underline-offset-4 hover:underline">
                        ${localizer.localize("register.action.signIn")}
                    </a>
                </div>
            @endif
        </div>
    `
)
