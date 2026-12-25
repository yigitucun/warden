@import java.util.Map
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.attackprotection.domain.HibpAction
@import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmAttackProtection settings
@param boolean hibpEnabled
@param HibpAction hibpAction
@param boolean hibpProtectSignup
@param boolean hibpProtectPasswordReset
@param boolean hibpProtectPasswordChange
@param String hibpTimeoutMs
@param boolean hibpFailOpen
@param String errorMessage = null
@param Map<String, String> fieldErrors = Map.of()

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.attackProtection.hibp.title"),
    content = @`
        <form method="post"
              action="/admin/realms/${realm.name()}/attack-protection/breached-passwords"
              class="max-w-4xl mx-auto space-y-6">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

            <div class="space-y-3">
                <a href="/admin/realms/${realm.name()}/attack-protection" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.attackProtection.action.backToOverview")}</span>
                </a>
                <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                    <div class="space-y-1 min-w-0">
                        <div class="flex flex-wrap items-center gap-2.5">
                            <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.attackProtection.hibp.title")}</h1>
                            <span data-status-pill="hibp-status"
                                  data-enabled-label="${localizer.text("common.enabled")}"
                                  data-disabled-label="${localizer.text("common.disabled")}"
                                  class="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted/40 px-2.5 py-0.5 text-xs font-medium text-foreground">
                                <span data-status-dot class="size-2 rounded-full ${hibpEnabled ? "bg-emerald-500" : "bg-muted-foreground/40"}" aria-hidden="true"></span>
                                <span data-status-label>${hibpEnabled ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}</span>
                            </span>
                        </div>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.hibp.description")}</p>
                    </div>
                    <label for="hibp-enabled" class="inline-flex items-center gap-2.5 shrink-0 pt-0.5 cursor-pointer">
                        <span class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.attackProtection.field.masterToggle")}</span>
                        <input id="hibp-enabled"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0"
                               name="hibpEnabled"
                               value="true"
                               checked="${hibpEnabled}"
                               data-master-toggle="hibp-status"
                               aria-label="${localizer.text("admin.attackProtection.hibp.field.enabled")}">
                    </label>
                </div>
            </div>

            @if(errorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            <div class="flex items-start gap-3 rounded-xl border border-border bg-muted/30 p-4">
                @template.tag.icon(name = "info", className = "size-4 shrink-0 text-muted-foreground mt-0.5")
                <div class="space-y-1 text-sm">
                    <p class="font-medium text-foreground">${localizer.localize("admin.attackProtection.hibp.privacy.title")}</p>
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.hibp.privacy.description")}</p>
                </div>
            </div>

            <section class="rounded-xl border border-border bg-card overflow-hidden">
                <div class="border-b border-border px-5 py-4 sm:px-6">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.section.detection")}</h2>
                </div>
                <div class="grid gap-4 p-5 sm:p-6 md:grid-cols-[minmax(0,220px)_1fr] md:gap-8">
                    <div class="space-y-1">
                        <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.hibp.field.action")}</h3>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.hibp.field.actionHelp")}</p>
                    </div>
                    <fieldset class="space-y-2 min-w-0">
                        <legend class="sr-only">${localizer.localize("admin.attackProtection.hibp.field.action")}</legend>
                        <div class="grid gap-3 sm:grid-cols-2" data-radio-card-group="hibpAction">
                            <label class="warden-radio-card" data-radio-card data-checked="${hibpAction == HibpAction.WARN ? "true" : "false"}">
                                <input type="radio" class="sr-only" name="hibpAction" value="WARN" checked="${hibpAction == HibpAction.WARN}">
                                <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.hibp.action.warn")}</span>
                                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.hibp.action.warnHelp")}</span>
                            </label>
                            <label class="warden-radio-card" data-radio-card data-checked="${hibpAction == HibpAction.BLOCK ? "true" : "false"}">
                                <input type="radio" class="sr-only" name="hibpAction" value="BLOCK" checked="${hibpAction == HibpAction.BLOCK}">
                                <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.hibp.action.block")}</span>
                                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.hibp.action.blockHelp")}</span>
                            </label>
                        </div>
                        @if(fieldErrors.containsKey("hibpAction"))
                            <p class="text-xs text-destructive">${fieldErrors.get("hibpAction")}</p>
                        @endif
                    </fieldset>
                </div>
            </section>

            <section class="space-y-3">
                <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.section.response")}</h2>
                <div class="space-y-2.5">
                    <label for="hibp-protect-signup" class="flex items-center justify-between gap-4 rounded-xl border border-border bg-card p-4 cursor-pointer">
                        <span class="space-y-0.5 min-w-0">
                            <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.hibp.flow.signup")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.hibp.flow.signupHelp")}</span>
                        </span>
                        <input id="hibp-protect-signup"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0"
                               name="hibpProtectSignup"
                               value="true"
                               checked="${hibpProtectSignup}">
                    </label>

                    <label for="hibp-protect-reset" class="flex items-center justify-between gap-4 rounded-xl border border-border bg-card p-4 cursor-pointer">
                        <span class="space-y-0.5 min-w-0">
                            <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.hibp.flow.passwordReset")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.hibp.flow.passwordResetHelp")}</span>
                        </span>
                        <input id="hibp-protect-reset"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0"
                               name="hibpProtectPasswordReset"
                               value="true"
                               checked="${hibpProtectPasswordReset}">
                    </label>

                    <label for="hibp-protect-change" class="flex items-center justify-between gap-4 rounded-xl border border-border bg-card p-4 cursor-pointer">
                        <span class="space-y-0.5 min-w-0">
                            <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.hibp.flow.passwordChange")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.hibp.flow.passwordChangeHelp")}</span>
                        </span>
                        <input id="hibp-protect-change"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0"
                               name="hibpProtectPasswordChange"
                               value="true"
                               checked="${hibpProtectPasswordChange}">
                    </label>
                </div>
            </section>

            <section class="rounded-xl border border-border bg-card overflow-hidden">
                <div class="border-b border-border px-5 py-4 sm:px-6">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.hibp.section.connection")}</h2>
                </div>
                <div class="divide-y divide-border">
                    <div class="grid gap-4 p-5 sm:p-6 md:grid-cols-[minmax(0,220px)_1fr] md:gap-8">
                        <div class="space-y-1">
                            <label for="hibp-timeout-ms" class="text-sm font-medium text-foreground">
                                ${localizer.localize("admin.attackProtection.hibp.field.timeoutMs")}
                            </label>
                            <p class="text-xs text-muted-foreground">
                                ${localizer.localize("admin.attackProtection.hibp.field.timeoutMsHelp", RealmAttackProtection.MIN_HIBP_TIMEOUT_MS, RealmAttackProtection.MAX_HIBP_TIMEOUT_MS)}
                            </p>
                        </div>
                        <div class="max-w-xs space-y-2">
                            <input id="hibp-timeout-ms"
                                   name="hibpTimeoutMs"
                                   type="number"
                                   min="${RealmAttackProtection.MIN_HIBP_TIMEOUT_MS}"
                                   max="${RealmAttackProtection.MAX_HIBP_TIMEOUT_MS}"
                                   value="${hibpTimeoutMs}"
                                   class="input w-full tabular-nums"
                                   required>
                            @if(fieldErrors.containsKey("hibpTimeoutMs"))
                                <p class="text-xs text-destructive">${fieldErrors.get("hibpTimeoutMs")}</p>
                            @endif
                        </div>
                    </div>

                    <div class="grid gap-4 p-5 sm:p-6 md:grid-cols-[minmax(0,220px)_1fr] md:gap-8">
                        <div class="space-y-1">
                            <label for="hibp-fail-open" class="text-sm font-medium text-foreground">
                                ${localizer.localize("admin.attackProtection.field.failOpen")}
                            </label>
                            <p class="text-xs text-muted-foreground">
                                ${localizer.localize("admin.attackProtection.hibp.field.failOpenHelp")}
                            </p>
                        </div>
                        <div class="flex items-center">
                            <input id="hibp-fail-open"
                                   type="checkbox"
                                   role="switch"
                                   class="input shrink-0"
                                   name="hibpFailOpen"
                                   value="true"
                                   checked="${hibpFailOpen}">
                        </div>
                    </div>

                    <div class="grid gap-4 p-5 sm:p-6 md:grid-cols-[minmax(0,220px)_1fr] md:gap-8">
                        <div class="space-y-1">
                            <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.hibp.action.testConnection")}</h3>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.hibp.test.help")}</p>
                        </div>
                        <div class="space-y-3 min-w-0">
                            <button type="button"
                                    class="btn"
                                    data-variant="outline"
                                    hx-post="/admin/realms/${realm.name()}/attack-protection/breached-passwords/test-hibp"
                                    hx-target="#hibp-test-result"
                                    hx-swap="innerHTML"
                                    hx-include="#hibp-timeout-ms">
                                ${localizer.localize("admin.attackProtection.hibp.action.testConnection")}
                            </button>
                            <div id="hibp-test-result" aria-live="polite"></div>
                        </div>
                    </div>
                </div>
            </section>

            <div class="flex items-center justify-end gap-2 pt-1">
                <a href="/admin/realms/${realm.name()}/attack-protection" class="btn" data-variant="outline">${localizer.localize("common.cancel")}</a>
                <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
            </div>
        </form>
    `
)
