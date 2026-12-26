@import java.util.Map
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param boolean emailMfaEnabled
@param String emailMfaCodeLength
@param String emailMfaCodeLifetimeMinutes
@param boolean emailProviderEnabled
@param String statusMessage = null
@param String errorMessage = null
@param boolean providerMissingError = false
@param Map<String, String> fieldErrors = Map.of()

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.mfa.email.title"),
    content = @`
        <form method="post"
              action="/admin/realms/${realm.name()}/mfa/email"
              class="max-w-4xl mx-auto space-y-6">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

            <div class="space-y-3">
                <a href="/admin/realms/${realm.name()}/mfa" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.mfa.action.backToOverview")}</span>
                </a>
                <div class="space-y-1">
                    <div class="flex flex-wrap items-center gap-2.5">
                        <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.mfa.email.title")}</h1>
                        @template.tag.statusBadge(
                            variant = emailMfaEnabled ? "success" : "neutral",
                            label = @`${emailMfaEnabled ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`
                        )
                    </div>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.mfa.email.description")}</p>
                </div>
            </div>

            @if(errorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section class="space-y-2">
                        <p>${errorMessage}</p>
                        @if(providerMissingError)
                            <a href="/admin/realms/${realm.name()}/email" class="inline-flex items-center text-sm font-medium underline underline-offset-4">
                                ${localizer.localize("admin.mfa.email.action.configureProvider")}
                            </a>
                        @endif
                    </section>
                </div>
            @endif

            @if(statusMessage != null)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                    <section>${statusMessage}</section>
                </div>
            @endif

            @if(!emailProviderEnabled && !providerMissingError)
                <div role="alert" class="alert">
                    @template.tag.icon(name = "alert-triangle")
                    <h2>${localizer.localize("admin.mfa.email.providerWarning.title")}</h2>
                    <section class="space-y-2">
                        <p>${localizer.localize("admin.mfa.email.providerWarning.description")}</p>
                        <a href="/admin/realms/${realm.name()}/email" class="inline-flex items-center text-sm font-medium underline underline-offset-4">
                            ${localizer.localize("admin.mfa.email.action.configureProvider")}
                        </a>
                    </section>
                </div>
            @endif

            <section class="rounded-xl border border-border bg-card overflow-hidden">
                <div class="border-b border-border px-5 py-4 sm:px-6">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.mfa.email.section.settings")}</h2>
                </div>
                <div class="p-5 sm:p-6 space-y-6">
                    <label for="email-mfa-enabled" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="email-mfa-enabled-label">${localizer.localize("admin.mfa.email.field.enabled")}</strong>
                                <span id="email-mfa-enabled-description">${localizer.localize("admin.mfa.email.field.enabledHelp")}</span>
                            </span>
                            <input id="email-mfa-enabled"
                                   type="checkbox"
                                   role="switch"
                                   class="input shrink-0"
                                   name="emailMfaEnabled"
                                   value="true"
                                   checked="${emailMfaEnabled}"
                                   aria-labelledby="email-mfa-enabled-label"
                                   aria-describedby="email-mfa-enabled-description" />
                        </span>
                    </label>

                    <div class="grid gap-4 sm:grid-cols-2 border-t border-border pt-6">
                        <div class="space-y-2">
                            <label for="email-mfa-code-length" class="label">${localizer.localize("admin.mfa.email.field.codeLength")}</label>
                            <input id="email-mfa-code-length"
                                   name="emailMfaCodeLength"
                                   type="number"
                                   min="${Realm.MIN_EMAIL_MFA_CODE_LENGTH}"
                                   max="${Realm.MAX_EMAIL_MFA_CODE_LENGTH}"
                                   value="${emailMfaCodeLength}"
                                   class="input w-full tabular-nums"
                                   required>
                            @if(fieldErrors.containsKey("emailMfaCodeLength"))
                                <p class="text-xs text-destructive">${fieldErrors.get("emailMfaCodeLength")}</p>
                            @else
                                <p class="text-xs text-muted-foreground">${localizer.localize("admin.mfa.email.field.codeLengthHelp", Realm.MIN_EMAIL_MFA_CODE_LENGTH, Realm.MAX_EMAIL_MFA_CODE_LENGTH)}</p>
                            @endif
                        </div>

                        <div class="space-y-2">
                            <label for="email-mfa-code-lifetime" class="label">${localizer.localize("admin.mfa.email.field.codeLifetimeMinutes")}</label>
                            <input id="email-mfa-code-lifetime"
                                   name="emailMfaCodeLifetimeMinutes"
                                   type="number"
                                   min="${Realm.MIN_EMAIL_MFA_CODE_LIFETIME_MINUTES}"
                                   max="${Realm.MAX_EMAIL_MFA_CODE_LIFETIME_MINUTES}"
                                   value="${emailMfaCodeLifetimeMinutes}"
                                   class="input w-full tabular-nums"
                                   required>
                            @if(fieldErrors.containsKey("emailMfaCodeLifetimeMinutes"))
                                <p class="text-xs text-destructive">${fieldErrors.get("emailMfaCodeLifetimeMinutes")}</p>
                            @else
                                <p class="text-xs text-muted-foreground">${localizer.localize("admin.mfa.email.field.codeLifetimeMinutesHelp", Realm.MIN_EMAIL_MFA_CODE_LIFETIME_MINUTES, Realm.MAX_EMAIL_MFA_CODE_LIFETIME_MINUTES)}</p>
                            @endif
                        </div>
                    </div>
                </div>
            </section>

            <div class="flex items-center justify-end gap-2 pt-1">
                <a href="/admin/realms/${realm.name()}/mfa" class="btn" data-variant="outline">${localizer.localize("common.cancel")}</a>
                <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
            </div>
        </form>
    `
)
