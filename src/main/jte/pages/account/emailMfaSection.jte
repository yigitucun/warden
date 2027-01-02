@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String csrfParameterName
@param String csrfToken
@param boolean emailMfaEnabled = false
@param boolean emailMfaHasEmail = false
@param boolean emailMfaEligible = false
@param String emailMfaMaskedEmail = ""
@param int emailMfaCodeLength = 6
@param int emailMfaCodeLifetimeMinutes = 5
@param boolean canDisableEmailMfa = true
@param boolean hasPassword = true
@param String emailMfaErrorMessage = null
@param String emailMfaStatusMessage = null

<section id="account-email-mfa-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.emailMfa.title")}</h2>
                @if(emailMfaEnabled)
                    @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("account.mfa.badge.enabled")}`)
                @else
                    @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("account.mfa.badge.disabled")}`)
                @endif
            </div>
            <p class="text-sm text-muted-foreground">${localizer.localize("account.emailMfa.description")}</p>
        </div>

        @if(!emailMfaEnabled && emailMfaEligible)
            <form method="post"
                  action="/realms/${realmName}/account/mfa/email/enable"
                  hx-post="/realms/${realmName}/account/mfa/email/enable"
                  hx-target="#account-email-mfa-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  class="shrink-0">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <button type="submit" class="btn" data-variant="outline">
                    @template.tag.icon(name = "mail", dataIcon = "inline-start")
                    <span>${localizer.localize("account.emailMfa.action.enable")}</span>
                </button>
            </form>
        @endif
    </div>

    @if(emailMfaErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${emailMfaErrorMessage}</section>
        </div>
    @endif

    @if(emailMfaStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${emailMfaStatusMessage}</section>
        </div>
    @endif

    @if(!emailMfaEnabled)
        @if(!emailMfaHasEmail)
            <div role="status" class="alert">
                @template.tag.icon(name = "info")
                <h2>${localizer.localize("account.emailMfa.noEmail.title")}</h2>
                <section class="space-y-1">
                    <p>${localizer.localize("account.emailMfa.noEmail.description")}</p>
                    <a href="/realms/${realmName}/account" class="inline-flex text-sm font-medium underline underline-offset-4">
                        ${localizer.localize("account.emailMfa.action.updateProfile")}
                    </a>
                </section>
            </div>
        @elseif(!emailMfaEligible)
            <div role="status" class="alert">
                @template.tag.icon(name = "alert-triangle")
                <h2>${localizer.localize("account.emailMfa.unverified.title")}</h2>
                <section>${localizer.localize("account.emailMfa.unverified.description", emailMfaMaskedEmail)}</section>
            </div>
        @else
            <p class="text-xs text-muted-foreground">
                ${localizer.localize("account.emailMfa.readyHint", emailMfaMaskedEmail, emailMfaCodeLength, emailMfaCodeLifetimeMinutes)}
            </p>
        @endif
    @else
        <div class="border-t pt-4 space-y-4">
            <p class="text-xs text-muted-foreground tabular-nums">
                ${localizer.localize("account.emailMfa.enabledHint", emailMfaMaskedEmail, emailMfaCodeLength, emailMfaCodeLifetimeMinutes)}
            </p>

            @if(!canDisableEmailMfa)
                <div role="status" class="alert">
                    @template.tag.icon(name = "info")
                    <h2>${localizer.localize("account.mfa.lastFactor.title")}</h2>
                    <section>${localizer.localize("account.mfa.lastFactor.description")}</section>
                </div>
            @endif

            <form method="post"
                  action="/realms/${realmName}/account/mfa/email/disable"
                  hx-post="/realms/${realmName}/account/mfa/email/disable"
                  hx-target="#account-email-mfa-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  class="space-y-3">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <p class="text-sm text-muted-foreground">${localizer.localize(hasPassword ? "account.emailMfa.disable.description" : "account.emailMfa.disable.descriptionNoPassword")}</p>
                <div class="flex flex-col gap-3 sm:flex-row sm:items-end">
                    @if(hasPassword)
                        <div class="max-w-xs flex-1 space-y-2">
                            <label for="email-mfa-disable-password" class="label">${localizer.localize("account.security.field.currentPassword")}</label>
                            <input id="email-mfa-disable-password"
                                   name="currentPassword"
                                   type="password"
                                   value=""
                                   class="input w-full"
                                   placeholder="${localizer.text("account.security.field.currentPasswordPlaceholder")}"
                                   required
                                   disabled="${!canDisableEmailMfa}"
                                   autocomplete="current-password">
                        </div>
                    @endif
                    <button type="submit" class="btn shrink-0" data-variant="outline" disabled="${!canDisableEmailMfa}">
                        ${localizer.localize("account.emailMfa.action.disable")}
                    </button>
                </div>
            </form>
        </div>
    @endif
</section>
