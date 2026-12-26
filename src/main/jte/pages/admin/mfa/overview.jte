@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.MfaPolicy
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param MfaPolicy selectedPolicy = MfaPolicy.NEVER
@param String statusMessage = null
@param String errorMessage = null
@param String selfLockoutSecurityUrl = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.mfa.title"),
    content = @`
        <div class="max-w-4xl mx-auto space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.mfa.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.mfa.description", realm.name())}</p>
            </div>

            @if(errorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section class="space-y-2">
                        <p>${errorMessage}</p>
                        @if(selfLockoutSecurityUrl != null)
                            <a href="${selfLockoutSecurityUrl}" class="inline-flex items-center text-sm font-medium underline underline-offset-4">
                                ${localizer.localize("admin.mfa.action.enrollSelf")}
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

            <section class="space-y-3">
                <div class="space-y-0.5">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.mfa.section.factors")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.mfa.section.factorsDescription")}</p>
                </div>

                <div class="space-y-3">
                    <div class="flex items-center gap-4 rounded-xl border border-border bg-card p-5">
                        <span class="flex size-10 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50 text-foreground">
                            @template.tag.icon(name = "smartphone", className = "size-5 shrink-0")
                        </span>
                        <span class="min-w-0 flex-1 space-y-0.5">
                            <span class="block text-sm font-semibold text-foreground">${localizer.localize("admin.mfa.factor.totp.title")}</span>
                            <span class="block text-sm text-muted-foreground">${localizer.localize("admin.mfa.factor.totp.summary")}</span>
                        </span>
                        <span class="flex shrink-0 items-center gap-3">
                            @template.tag.statusBadge(
                                variant = "success",
                                label = @`${localizer.localize("common.enabled")}`
                            )
                        </span>
                    </div>

                    <a href="/admin/realms/${realm.name()}"
                       class="group flex items-center gap-4 rounded-xl border border-border bg-card p-5 transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                        <span class="flex size-10 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50 text-foreground">
                            @template.tag.icon(name = "keys", className = "size-5 shrink-0")
                        </span>
                        <span class="min-w-0 flex-1 space-y-0.5">
                            <span class="block text-sm font-semibold text-foreground">${localizer.localize("admin.mfa.factor.passkeys.title")}</span>
                            <span class="block text-sm text-muted-foreground">${localizer.localize("admin.mfa.factor.passkeys.summary")}</span>
                        </span>
                        <span class="flex shrink-0 items-center gap-3">
                            @template.tag.statusBadge(
                                variant = realm.passkeysEnabled() ? "success" : "neutral",
                                label = @`${realm.passkeysEnabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`
                            )
                            @template.tag.icon(name = "chevron-right", className = "size-4 shrink-0 text-muted-foreground transition-transform group-hover:translate-x-0.5")
                        </span>
                    </a>

                    <a href="/admin/realms/${realm.name()}/mfa/email"
                       class="group flex items-center gap-4 rounded-xl border border-border bg-card p-5 transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                        <span class="flex size-10 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50 text-foreground">
                            @template.tag.icon(name = "mail", className = "size-5 shrink-0")
                        </span>
                        <span class="min-w-0 flex-1 space-y-0.5">
                            <span class="block text-sm font-semibold text-foreground">${localizer.localize("admin.mfa.factor.email.title")}</span>
                            <span class="block text-sm text-muted-foreground">${localizer.localize("admin.mfa.factor.email.summary")}</span>
                        </span>
                        <span class="flex shrink-0 items-center gap-3">
                            @template.tag.statusBadge(
                                variant = realm.emailMfaEnabled() ? "success" : "neutral",
                                label = @`${realm.emailMfaEnabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`
                            )
                            @template.tag.icon(name = "chevron-right", className = "size-4 shrink-0 text-muted-foreground transition-transform group-hover:translate-x-0.5")
                        </span>
                    </a>

                    <div class="flex items-center gap-4 rounded-xl border border-border bg-card p-5">
                        <span class="flex size-10 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50 text-foreground">
                            @template.tag.icon(name = "shield-check", className = "size-5 shrink-0")
                        </span>
                        <span class="min-w-0 flex-1 space-y-0.5">
                            <span class="block text-sm font-semibold text-foreground">${localizer.localize("admin.mfa.factor.recovery.title")}</span>
                            <span class="block text-sm text-muted-foreground">${localizer.localize("admin.mfa.factor.recovery.summary")}</span>
                        </span>
                        <span class="flex shrink-0 items-center gap-3">
                            @template.tag.statusBadge(
                                variant = "success",
                                label = @`${localizer.localize("common.enabled")}`
                            )
                        </span>
                    </div>
                </div>
            </section>

            <form method="post"
                  action="/admin/realms/${realm.name()}/mfa/policy"
                  class="rounded-xl border border-border bg-card p-5 sm:p-6 space-y-5">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                <fieldset class="fieldset">
                    <legend data-variant="label">${localizer.localize("admin.mfa.policy.title")}</legend>
                    <p>${localizer.localize("admin.mfa.policy.description")}</p>

                    <div role="radiogroup" class="grid gap-3 sm:grid-cols-2 pt-2">
                        <label for="mfa-policy-never" class="flex">
                            <span class="field" data-orientation="horizontal">
                                <span class="min-w-0">
                                    <strong id="mfa-policy-never-label">${localizer.localize("admin.mfa.policy.never.title")}</strong>
                                    <span id="mfa-policy-never-description">${localizer.localize("admin.mfa.policy.never.description")}</span>
                                </span>
                                <input type="radio"
                                       class="input"
                                       id="mfa-policy-never"
                                       name="mfaPolicy"
                                       value="NEVER"
                                       checked="${selectedPolicy == MfaPolicy.NEVER}"
                                       aria-labelledby="mfa-policy-never-label"
                                       aria-describedby="mfa-policy-never-description" />
                            </span>
                        </label>

                        <label for="mfa-policy-always" class="flex">
                            <span class="field" data-orientation="horizontal">
                                <span class="min-w-0">
                                    <strong id="mfa-policy-always-label">${localizer.localize("admin.mfa.policy.always.title")}</strong>
                                    <span id="mfa-policy-always-description">${localizer.localize("admin.mfa.policy.always.description")}</span>
                                </span>
                                <input type="radio"
                                       class="input"
                                       id="mfa-policy-always"
                                       name="mfaPolicy"
                                       value="ALWAYS"
                                       checked="${selectedPolicy == MfaPolicy.ALWAYS}"
                                       aria-labelledby="mfa-policy-always-label"
                                       aria-describedby="mfa-policy-always-description" />
                            </span>
                        </label>
                    </div>
                </fieldset>

                <div class="flex items-center justify-end gap-2 border-t border-border pt-4">
                    <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
                </div>
            </form>
        </div>
    `
)
