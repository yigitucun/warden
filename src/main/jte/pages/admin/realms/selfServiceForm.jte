@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.AccessMode
@import com.yigitucun.warden.realm.domain.AccountLinkingMode
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param boolean emailProviderEnabled = true
@param String selfServiceStatusMessage = null
@param String selfServiceErrorMessage = null

!{
    AccessMode currentMode = realm.accessMode() != null ? realm.accessMode() : AccessMode.INVITE_ONLY;
    AccountLinkingMode currentLinkingMode = realm.accountLinkingMode() != null ? realm.accountLinkingMode() : AccountLinkingMode.MANUAL_ONLY;
}

<form id="realm-self-service-form"
      method="post"
      action="/admin/realms/${realm.name()}/self-service"
      hx-post="/admin/realms/${realm.name()}/self-service"
      hx-target="#realm-self-service-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-5">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
    <input type="hidden" name="emailAuthFieldsPresent" value="true">
    <input type="hidden" name="accountLinkingFieldsPresent" value="true">
    <input type="hidden" name="homeRealmDiscoveryFieldsPresent" value="true">

    @if(selfServiceErrorMessage != null && !selfServiceErrorMessage.isBlank())
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${selfServiceErrorMessage}</section>
        </div>
    @endif

    @if(selfServiceStatusMessage != null && !selfServiceStatusMessage.isBlank())
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${selfServiceStatusMessage}</section>
        </div>
    @endif

    <fieldset class="fieldset space-y-2">
        <legend class="text-sm font-medium text-foreground">${localizer.localize("admin.accessMode.label")}</legend>
        <div role="radiogroup" class="grid gap-3 sm:grid-cols-3">
            <label for="access-mode-open" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="access-mode-open-label">${localizer.localize("admin.accessMode.open.title")}</strong>
                        <span id="access-mode-open-desc">${localizer.localize("admin.accessMode.open.description")}</span>
                    </span>
                    <input id="access-mode-open"
                           type="radio"
                           class="input"
                           name="accessMode"
                           value="OPEN"
                           checked="${currentMode == AccessMode.OPEN}"
                           aria-labelledby="access-mode-open-label"
                           aria-describedby="access-mode-open-desc">
                </span>
            </label>

            <label for="access-mode-invite" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="access-mode-invite-label">${localizer.localize("admin.accessMode.inviteOnly.title")}</strong>
                        <span id="access-mode-invite-desc">${localizer.localize("admin.accessMode.inviteOnly.description")}</span>
                    </span>
                    <input id="access-mode-invite"
                           type="radio"
                           class="input"
                           name="accessMode"
                           value="INVITE_ONLY"
                           checked="${currentMode == AccessMode.INVITE_ONLY}"
                           aria-labelledby="access-mode-invite-label"
                           aria-describedby="access-mode-invite-desc">
                </span>
            </label>

            <label for="access-mode-waitlist" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="access-mode-waitlist-label">${localizer.localize("admin.accessMode.waitlist.title")}</strong>
                        <span id="access-mode-waitlist-desc">${localizer.localize("admin.accessMode.waitlist.description")}</span>
                    </span>
                    <input id="access-mode-waitlist"
                           type="radio"
                           class="input"
                           name="accessMode"
                           value="WAITLIST"
                           checked="${currentMode == AccessMode.WAITLIST}"
                           aria-labelledby="access-mode-waitlist-label"
                           aria-describedby="access-mode-waitlist-desc">
                </span>
            </label>
        </div>
    </fieldset>

    <div class="rounded-lg border border-border bg-muted/30 p-4 space-y-2">
        <label class="flex items-start justify-between gap-4 cursor-pointer">
            <span class="min-w-0">
                <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.accessMode.allowlist.label")}</span>
                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.accessMode.allowlist.help")}</span>
            </span>
            <input type="checkbox"
                   role="switch"
                   class="input shrink-0 mt-0.5"
                   name="allowlistEnabled"
                   value="true"
                   checked="${realm.allowlistEnabled()}">
        </label>
        <p class="text-xs text-muted-foreground">
            <span>${localizer.localize("admin.accessMode.allowlist.precedenceNote")}</span>
            <a href="/admin/realms/${realm.name()}/access-rules"
               class="ms-1 font-medium text-foreground underline underline-offset-4">
                ${localizer.localize("admin.accessRules.action.manage")}
            </a>
        </p>
    </div>

    <div class="space-y-3 border-t border-border pt-4">
        <label class="flex items-start gap-2.5 text-sm text-foreground">
            <input type="checkbox"
                   class="input shrink-0 mt-0.5"
                   name="emailVerificationRequired"
                   value="true"
                   checked="${realm.emailVerificationRequired()}">
            <span>
                <span class="block font-medium">${localizer.localize("admin.realms.field.emailVerificationRequired")}</span>
                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.realms.field.emailVerificationRequiredHelp")}</span>
            </span>
        </label>

        <label class="flex items-start gap-2.5 text-sm text-foreground">
            <input type="checkbox"
                   class="input shrink-0 mt-0.5"
                   name="passwordResetEnabled"
                   value="true"
                   checked="${realm.passwordResetEnabled()}">
            <span>
                <span class="block font-medium">${localizer.localize("admin.realms.field.passwordResetEnabled")}</span>
                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.realms.field.passwordResetEnabledHelp")}</span>
            </span>
        </label>
    </div>

    <div class="space-y-4 border-t border-border pt-4">
        @if(!emailProviderEnabled)
            <div role="alert" class="alert">
                @template.tag.icon(name = "alert-triangle")
                <h2>${localizer.localize("admin.emailAuth.providerWarning.title")}</h2>
                <section class="space-y-1">
                    <p>${localizer.localize("admin.emailAuth.providerWarning.description")}</p>
                    <a href="/admin/realms/${realm.name()}/email"
                       class="inline-flex items-center text-xs font-medium underline underline-offset-4">
                        ${localizer.localize("admin.mfa.email.action.configureProvider")}
                    </a>
                </section>
            </div>
        @endif

        <div class="space-y-3">
            <div class="space-y-0.5">
                <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.emailAuth.verification.title")}</h3>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.emailAuth.verification.description")}</p>
            </div>

            <div class="grid gap-3 sm:grid-cols-2">
                <label class="flex items-start justify-between gap-3 rounded-lg border border-border bg-muted/20 p-3.5 cursor-pointer">
                    <span class="min-w-0 space-y-0.5">
                        <span class="flex items-center gap-2 text-sm font-medium text-foreground">
                            @if(realm.emailVerificationLinkEnabled())
                                <span class="warden-sc-dot warden-sc-dot-success" aria-hidden="true"></span>
                            @endif
                            <span>${localizer.localize("admin.emailAuth.verificationLink.label")}</span>
                        </span>
                        <span class="block text-xs text-muted-foreground">${localizer.localize("admin.emailAuth.verificationLink.help")}</span>
                    </span>
                    <input type="checkbox"
                           role="switch"
                           class="input shrink-0 mt-0.5"
                           name="emailVerificationLinkEnabled"
                           value="true"
                           checked="${realm.emailVerificationLinkEnabled()}">
                </label>

                <label class="flex items-start justify-between gap-3 rounded-lg border border-border bg-muted/20 p-3.5 cursor-pointer">
                    <span class="min-w-0 space-y-0.5">
                        <span class="flex items-center gap-2 text-sm font-medium text-foreground">
                            @if(realm.emailVerificationCodeEnabled())
                                <span class="warden-sc-dot warden-sc-dot-success" aria-hidden="true"></span>
                            @endif
                            <span>${localizer.localize("admin.emailAuth.verificationCode.label")}</span>
                        </span>
                        <span class="block text-xs text-muted-foreground">${localizer.localize("admin.emailAuth.verificationCode.help")}</span>
                    </span>
                    <input type="checkbox"
                           role="switch"
                           class="input shrink-0 mt-0.5"
                           name="emailVerificationCodeEnabled"
                           value="true"
                           checked="${realm.emailVerificationCodeEnabled()}">
                </label>
            </div>
        </div>

        <div class="space-y-3">
            <div class="space-y-0.5">
                <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.emailAuth.passwordless.title")}</h3>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.emailAuth.passwordless.description")}</p>
            </div>

            <div class="grid gap-3 sm:grid-cols-2">
                <label class="flex items-start justify-between gap-3 rounded-lg border border-border bg-muted/20 p-3.5 cursor-pointer">
                    <span class="min-w-0 space-y-0.5">
                        <span class="flex items-center gap-2 text-sm font-medium text-foreground">
                            @if(realm.passwordlessEmailOtpEnabled())
                                <span class="warden-sc-dot warden-sc-dot-success" aria-hidden="true"></span>
                            @endif
                            <span>${localizer.localize("admin.emailAuth.passwordlessOtp.label")}</span>
                        </span>
                        <span class="block text-xs text-muted-foreground">${localizer.localize("admin.emailAuth.passwordlessOtp.help")}</span>
                    </span>
                    <input type="checkbox"
                           role="switch"
                           class="input shrink-0 mt-0.5"
                           name="passwordlessEmailOtpEnabled"
                           value="true"
                           checked="${realm.passwordlessEmailOtpEnabled()}">
                </label>

                <label class="flex items-start justify-between gap-3 rounded-lg border border-border bg-muted/20 p-3.5 cursor-pointer">
                    <span class="min-w-0 space-y-0.5">
                        <span class="flex items-center gap-2 text-sm font-medium text-foreground">
                            @if(realm.passwordlessMagicLinkEnabled())
                                <span class="warden-sc-dot warden-sc-dot-success" aria-hidden="true"></span>
                            @endif
                            <span>${localizer.localize("admin.emailAuth.magicLink.label")}</span>
                        </span>
                        <span class="block text-xs text-muted-foreground">${localizer.localize("admin.emailAuth.magicLink.help")}</span>
                    </span>
                    <input type="checkbox"
                           role="switch"
                           class="input shrink-0 mt-0.5"
                           name="passwordlessMagicLinkEnabled"
                           value="true"
                           checked="${realm.passwordlessMagicLinkEnabled()}">
                </label>
            </div>
        </div>
    </div>

    <div class="space-y-4 border-t border-border pt-4">
        <div class="space-y-0.5">
            <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.accountLinking.title")}</h3>
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.accountLinking.description")}</p>
        </div>

        <fieldset class="fieldset space-y-2">
            <legend class="text-sm font-medium text-foreground">${localizer.localize("admin.accountLinking.mode.label")}</legend>
            <div role="radiogroup" class="grid gap-3 sm:grid-cols-2">
                <label for="account-linking-manual" class="flex">
                    <span class="field" data-orientation="horizontal">
                        <span class="min-w-0">
                            <strong id="account-linking-manual-label">${localizer.localize("admin.accountLinking.mode.manualOnly.title")}</strong>
                            <span id="account-linking-manual-desc">${localizer.localize("admin.accountLinking.mode.manualOnly.description")}</span>
                        </span>
                        <input id="account-linking-manual"
                               type="radio"
                               class="input"
                               name="accountLinkingMode"
                               value="MANUAL_ONLY"
                               checked="${currentLinkingMode == AccountLinkingMode.MANUAL_ONLY}"
                               aria-labelledby="account-linking-manual-label"
                               aria-describedby="account-linking-manual-desc">
                    </span>
                </label>

                <label for="account-linking-verified" class="flex">
                    <span class="field" data-orientation="horizontal">
                        <span class="min-w-0">
                            <strong id="account-linking-verified-label">${localizer.localize("admin.accountLinking.mode.verifiedAuto.title")}</strong>
                            <span id="account-linking-verified-desc">${localizer.localize("admin.accountLinking.mode.verifiedAuto.description")}</span>
                        </span>
                        <input id="account-linking-verified"
                               type="radio"
                               class="input"
                               name="accountLinkingMode"
                               value="VERIFIED_EMAIL_AUTO"
                               checked="${currentLinkingMode == AccountLinkingMode.VERIFIED_EMAIL_AUTO}"
                               aria-labelledby="account-linking-verified-label"
                               aria-describedby="account-linking-verified-desc">
                    </span>
                </label>
            </div>
        </fieldset>

        <div class="rounded-lg border border-border bg-muted/30 p-4">
            <label class="flex items-start justify-between gap-4 cursor-pointer">
                <span class="min-w-0">
                    <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.accountLinking.selfService.label")}</span>
                    <span class="block text-xs text-muted-foreground">${localizer.localize("admin.accountLinking.selfService.help")}</span>
                </span>
                <input type="checkbox"
                       role="switch"
                       class="input shrink-0 mt-0.5"
                       name="allowSelfServiceAccountLinking"
                       value="true"
                       checked="${realm.allowSelfServiceAccountLinking()}">
            </label>
        </div>
    </div>

    <div class="space-y-4 border-t border-border pt-4">
        <div class="space-y-0.5">
            <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.homeRealmDiscovery.title")}</h3>
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.homeRealmDiscovery.description")}</p>
        </div>

        <div class="rounded-lg border border-border bg-muted/30 p-4 space-y-2">
            <label class="flex items-start justify-between gap-4 cursor-pointer">
                <span class="min-w-0">
                    <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.homeRealmDiscovery.enabled.label")}</span>
                    <span class="block text-xs text-muted-foreground">${localizer.localize("admin.homeRealmDiscovery.enabled.help")}</span>
                </span>
                <input type="checkbox"
                       role="switch"
                       class="input shrink-0 mt-0.5"
                       name="homeRealmDiscoveryEnabled"
                       value="true"
                       checked="${realm.homeRealmDiscoveryEnabled()}">
            </label>
            <p class="text-xs text-muted-foreground">
                <span>${localizer.localize("admin.homeRealmDiscovery.enabled.orgDomainsNote")}</span>
                <a href="/admin/realms/${realm.name()}/organizations"
                   class="ms-1 font-medium text-foreground underline underline-offset-4">
                    ${localizer.localize("admin.homeRealmDiscovery.action.manageOrganizations")}
                </a>
            </p>
        </div>
    </div>

    <div class="flex flex-wrap items-center justify-between gap-3 pt-2">
        <div class="flex items-center gap-3 text-xs text-muted-foreground">
            @if(currentMode == AccessMode.WAITLIST)
                <a href="/admin/realms/${realm.name()}/waitlist"
                   class="font-medium text-foreground underline underline-offset-4">
                    ${localizer.localize("admin.waitlist.action.openQueue")}
                </a>
            @endif
        </div>
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
