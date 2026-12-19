@import java.util.List
@import com.yigitucun.warden.mfa.application.TotpSetupData
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String csrfParameterName
@param String csrfToken
@param boolean mfaEnabled = false
@param TotpSetupData mfaSetupData = null
@param long unusedRecoveryCodes = 0
@param List<String> oneTimeRecoveryCodes = List.of()
@param String mfaErrorMessage = null
@param String mfaStatusMessage = null

<section id="account-mfa-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.mfa.title")}</h2>
                @if(mfaEnabled)
                    <span class="badge" data-variant="outline">${localizer.localize("account.mfa.badge.enabled")}</span>
                @else
                    <span class="badge" data-variant="secondary">${localizer.localize("account.mfa.badge.disabled")}</span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">${localizer.localize("account.mfa.description")}</p>
        </div>

        @if(!mfaEnabled && mfaSetupData == null)
            <form method="post"
                  action="/realms/${realmName}/account/mfa/setup"
                  hx-post="/realms/${realmName}/account/mfa/setup"
                  hx-target="#account-mfa-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  class="shrink-0">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <button type="submit" class="btn" data-variant="outline">
                    @template.tag.icon(name = "shield", dataIcon = "inline-start")
                    <span>${localizer.localize("account.mfa.action.beginSetup")}</span>
                </button>
            </form>
        @endif
    </div>

    @if(mfaErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${mfaErrorMessage}</section>
        </div>
    @endif

    @if(mfaStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${mfaStatusMessage}</section>
        </div>
    @endif

    @if(!oneTimeRecoveryCodes.isEmpty())
        <div role="alert" class="alert">
            @template.tag.icon(name = "alert-triangle")
            <h2>${localizer.localize("account.mfa.recovery.oneTimeTitle")}</h2>
            <section class="space-y-3">
                <p>${localizer.localize("account.mfa.recovery.oneTimeWarning")}</p>
                <div class="grid grid-cols-2 gap-2 sm:grid-cols-5 rounded-lg border bg-muted p-3">
                    @for(String recoveryCode : oneTimeRecoveryCodes)
                        <code class="font-mono text-xs text-foreground select-all">${recoveryCode}</code>
                    @endfor
                </div>
                <div>
                    <button type="button"
                            class="btn"
                            data-variant="outline"
                            data-size="xs"
                            data-copy-value="${String.join("\n", oneTimeRecoveryCodes)}"
                            data-copied-label="${localizer.text("common.copied")}"
                            title="${localizer.text("common.copy")}">
                        @template.tag.icon(name = "copy", dataIcon = "inline-start")
                        <span>${localizer.localize("common.copy")}</span>
                    </button>
                </div>
            </section>
        </div>
    @endif

    @if(!mfaEnabled && mfaSetupData != null)
        <div class="border-t pt-4 space-y-4">
            <p class="text-sm text-foreground">${localizer.localize("account.mfa.setup.instructions")}</p>

            <div class="flex flex-col gap-5 sm:flex-row sm:items-center">
                <img src="${mfaSetupData.qrCodeDataUri()}"
                     alt="${localizer.text("account.mfa.setup.qrAlt")}"
                     class="size-44 shrink-0 rounded-lg border p-1">

                <div class="space-y-2 min-w-0">
                    <span class="block text-xs font-medium text-muted-foreground">${localizer.localize("account.mfa.setup.secretLabel")}</span>
                    <div class="flex items-center gap-1.5">
                        <code class="font-mono text-xs text-foreground break-all rounded-md border bg-muted px-2.5 py-1.5 select-all">${mfaSetupData.base32Secret()}</code>
                        <button type="button"
                                class="btn shrink-0"
                                data-variant="ghost"
                                data-size="icon-xs"
                                data-copy-value="${mfaSetupData.base32Secret()}"
                                data-copied-label="${localizer.text("common.copied")}"
                                aria-label="${localizer.text("common.copy")}"
                                title="${localizer.text("common.copy")}">
                            @template.tag.icon(name = "copy")
                        </button>
                    </div>
                </div>
            </div>

            <form method="post"
                  action="/realms/${realmName}/account/mfa/confirm"
                  hx-post="/realms/${realmName}/account/mfa/confirm"
                  hx-target="#account-mfa-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

                <div class="max-w-xs space-y-2">
                    <label for="mfa-confirm-code" class="label">${localizer.localize("account.mfa.setup.codeLabel")}</label>
                    <input id="mfa-confirm-code"
                           name="code"
                           type="text"
                           inputmode="numeric"
                           pattern="[0-9]{6}"
                           maxlength="6"
                           class="input w-full font-mono text-sm tracking-widest tabular-nums"
                           placeholder="${localizer.text("account.mfa.setup.codePlaceholder")}"
                           aria-describedby="mfa-confirm-code-help"
                           required
                           autocomplete="one-time-code">
                    <p id="mfa-confirm-code-help" class="text-xs text-muted-foreground">${localizer.localize("account.mfa.setup.codeHelp")}</p>
                </div>

                <div class="flex items-center gap-2">
                    <button type="submit" class="btn" data-variant="outline">${localizer.localize("account.mfa.action.confirmSetup")}</button>
                    <button type="submit"
                            formaction="/realms/${realmName}/account/mfa/cancel"
                            hx-post="/realms/${realmName}/account/mfa/cancel"
                            hx-target="#account-mfa-section"
                            hx-swap="outerHTML"
                            formnovalidate
                            class="btn"
                            data-variant="ghost">
                        ${localizer.localize("account.mfa.action.cancelSetup")}
                    </button>
                </div>
            </form>
        </div>
    @endif

    @if(mfaEnabled)
        <div class="border-t pt-4 space-y-4">
            <p class="text-xs text-muted-foreground tabular-nums">
                ${localizer.localize("account.mfa.recovery.remaining", unusedRecoveryCodes)}
            </p>

            <form method="post"
                  action="/realms/${realmName}/account/mfa/disable"
                  hx-post="/realms/${realmName}/account/mfa/disable"
                  hx-target="#account-mfa-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  class="space-y-3">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <p class="text-sm text-muted-foreground">${localizer.localize("account.mfa.disable.description")}</p>
                <div class="flex flex-col gap-3 sm:flex-row sm:items-end">
                    <div class="max-w-xs flex-1 space-y-2">
                        <label for="mfa-disable-password" class="label">${localizer.localize("account.security.field.currentPassword")}</label>
                        <input id="mfa-disable-password"
                               name="currentPassword"
                               type="password"
                               value=""
                               class="input w-full"
                               placeholder="${localizer.text("account.security.field.currentPasswordPlaceholder")}"
                               required
                               autocomplete="current-password">
                    </div>
                    <button type="submit" class="btn shrink-0" data-variant="outline">
                        ${localizer.localize("account.mfa.action.disable")}
                    </button>
                </div>
            </form>
        </div>
    @endif
</section>
