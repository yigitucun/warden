@import java.util.Map
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmAttackProtection settings
@param boolean bruteForceEnabled
@param boolean bruteForceUseCustom
@param String maxFailedAttempts
@param String failureWindowSeconds
@param String lockoutDurationSeconds
@param String bruteForceAllowlist
@param String errorMessage = null
@param Map<String, String> fieldErrors = Map.of()

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.attackProtection.bruteForce.title"),
    content = @`
        <form method="post"
              action="/admin/realms/${realm.name()}/attack-protection/brute-force"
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
                            <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.attackProtection.bruteForce.title")}</h1>
                            @template.tag.statusBadge(
                                variant = bruteForceEnabled ? "success" : "neutral",
                                label = @`${bruteForceEnabled ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`,
                                statusPillKey = "brute-force-status",
                                enabledLabel = localizer.text("common.enabled"),
                                disabledLabel = localizer.text("common.disabled")
                            )
                        </div>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.bruteForce.description")}</p>
                    </div>
                    <label for="bf-enabled" class="inline-flex items-center gap-2.5 shrink-0 pt-0.5 cursor-pointer">
                        <span class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.attackProtection.field.masterToggle")}</span>
                        <input id="bf-enabled"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0"
                               name="bruteForceEnabled"
                               value="true"
                               checked="${bruteForceEnabled}"
                               data-master-toggle="brute-force-status"
                               aria-label="${localizer.text("admin.realms.field.bruteForceEnabled")}">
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

            <section class="rounded-xl border border-border bg-card overflow-hidden">
                <div class="border-b border-border px-5 py-4 sm:px-6">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.section.detection")}</h2>
                </div>
                <div class="divide-y divide-border">
                    <div class="grid gap-4 p-5 sm:p-6 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
                        <div class="space-y-1">
                            <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.bruteForce.field.threshold")}</h3>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.bruteForce.field.thresholdHelp")}</p>
                        </div>
                        <div class="space-y-4 min-w-0">
                            <fieldset class="fieldset">
                                <legend class="sr-only">${localizer.localize("admin.attackProtection.bruteForce.field.threshold")}</legend>
                                <div role="radiogroup" class="grid gap-3 sm:grid-cols-2">
                                    <label for="bf-preset-default" class="flex">
                                        <span class="field" data-orientation="horizontal">
                                            <span class="min-w-0">
                                                <strong id="bf-preset-default-label">${localizer.localize("admin.attackProtection.preset.default")}</strong>
                                                <span id="bf-preset-default-description" class="tabular-nums">
                                                    ${localizer.localize("admin.attackProtection.bruteForce.preset.defaultSummary",
                                                        RealmAttackProtection.DEFAULT_MAX_FAILED_ATTEMPTS,
                                                        RealmAttackProtection.DEFAULT_FAILURE_WINDOW_SECONDS,
                                                        RealmAttackProtection.DEFAULT_LOCKOUT_DURATION_SECONDS)}
                                                </span>
                                            </span>
                                            <input type="radio" class="input" id="bf-preset-default" name="bruteForceUseCustom" value="false"
                                                   checked="${!bruteForceUseCustom}"
                                                   aria-labelledby="bf-preset-default-label" aria-describedby="bf-preset-default-description" />
                                        </span>
                                    </label>
                                    <label for="bf-preset-custom" class="flex">
                                        <span class="field" data-orientation="horizontal">
                                            <span class="min-w-0">
                                                <strong id="bf-preset-custom-label">${localizer.localize("admin.attackProtection.preset.custom")}</strong>
                                                <span id="bf-preset-custom-description">${localizer.localize("admin.attackProtection.bruteForce.preset.customHelp")}</span>
                                            </span>
                                            <input type="radio" class="input" id="bf-preset-custom" name="bruteForceUseCustom" value="true"
                                                   checked="${bruteForceUseCustom}"
                                                   aria-labelledby="bf-preset-custom-label" aria-describedby="bf-preset-custom-description" />
                                        </span>
                                    </label>
                                </div>
                            </fieldset>

                            <div class="grid gap-4 lg:grid-cols-3 ${bruteForceUseCustom ? "" : "hidden"}"
                                 data-reveal-for-radio="bruteForceUseCustom"
                                 data-reveal-value="true"
                                 data-disable-when-hidden="true">
                                <div class="space-y-2">
                                    <label for="bf-max-attempts" class="label">${localizer.localize("admin.realms.field.maxLoginFailures")}</label>
                                    <input id="bf-max-attempts"
                                           name="maxFailedAttempts"
                                           type="number"
                                           min="${RealmAttackProtection.MIN_MAX_FAILED_ATTEMPTS}"
                                           max="${RealmAttackProtection.MAX_MAX_FAILED_ATTEMPTS}"
                                           value="${maxFailedAttempts}"
                                           disabled="${!bruteForceUseCustom}"
                                           class="input w-full tabular-nums"
                                           required>
                                    @if(fieldErrors.containsKey("maxFailedAttempts"))
                                        <p class="text-xs text-destructive">${fieldErrors.get("maxFailedAttempts")}</p>
                                    @endif
                                </div>

                                <div class="space-y-2">
                                    <label for="bf-window-seconds" class="label">${localizer.localize("admin.attackProtection.bruteForce.field.windowSeconds")}</label>
                                    <input id="bf-window-seconds"
                                           name="failureWindowSeconds"
                                           type="number"
                                           min="${RealmAttackProtection.MIN_FAILURE_WINDOW_SECONDS}"
                                           max="${RealmAttackProtection.MAX_FAILURE_WINDOW_SECONDS}"
                                           value="${failureWindowSeconds}"
                                           disabled="${!bruteForceUseCustom}"
                                           class="input w-full tabular-nums"
                                           required>
                                    @if(fieldErrors.containsKey("failureWindowSeconds"))
                                        <p class="text-xs text-destructive">${fieldErrors.get("failureWindowSeconds")}</p>
                                    @endif
                                </div>

                                <div class="space-y-2">
                                    <label for="bf-lockout-duration" class="label">${localizer.localize("admin.realms.field.lockoutDurationSeconds")}</label>
                                    <input id="bf-lockout-duration"
                                           name="lockoutDurationSeconds"
                                           type="number"
                                           min="${RealmAttackProtection.MIN_LOCKOUT_DURATION_SECONDS}"
                                           max="${RealmAttackProtection.MAX_LOCKOUT_DURATION_SECONDS}"
                                           value="${lockoutDurationSeconds}"
                                           disabled="${!bruteForceUseCustom}"
                                           class="input w-full tabular-nums"
                                           required>
                                    @if(fieldErrors.containsKey("lockoutDurationSeconds"))
                                        <p class="text-xs text-destructive">${fieldErrors.get("lockoutDurationSeconds")}</p>
                                    @endif
                                </div>
                            </div>
                        </div>
                    </div>

                    <div class="grid gap-4 p-5 sm:p-6 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
                        <div class="space-y-1">
                            <label for="bf-allowlist" class="text-sm font-medium text-foreground">
                                ${localizer.localize("admin.attackProtection.field.ipAllowlist")}
                            </label>
                            <p class="text-xs text-muted-foreground">
                                ${localizer.localize("admin.attackProtection.bruteForce.field.ipAllowlistHelp")}
                            </p>
                        </div>
                        <div class="space-y-2 min-w-0">
                            <textarea id="bf-allowlist"
                                      name="bruteForceAllowlist"
                                      rows="4"
                                      class="textarea w-full font-mono text-xs"
                                      placeholder="${localizer.text("admin.attackProtection.field.ipAllowlistPlaceholder")}"
                                      aria-describedby="bf-allowlist-help">${bruteForceAllowlist}</textarea>
                            @if(fieldErrors.containsKey("bruteForceAllowlist"))
                                <p class="text-xs text-destructive">${fieldErrors.get("bruteForceAllowlist")}</p>
                            @else
                                <p id="bf-allowlist-help" class="text-xs text-muted-foreground">
                                    ${localizer.localize("admin.attackProtection.field.ipAllowlistFormatHelp")}
                                </p>
                            @endif
                        </div>
                    </div>
                </div>
            </section>

            <div class="flex items-start gap-3 rounded-xl border border-border bg-muted/30 p-4">
                @template.tag.icon(name = "info", className = "size-4 shrink-0 text-muted-foreground mt-0.5")
                <div class="space-y-1 text-sm">
                    <p class="font-medium text-foreground">${localizer.localize("admin.attackProtection.bruteForce.currentBehavior.title")}</p>
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.bruteForce.currentBehavior.description")}</p>
                </div>
            </div>

            <div class="flex items-center justify-end gap-2 pt-1">
                <a href="/admin/realms/${realm.name()}/attack-protection" class="btn" data-variant="outline">${localizer.localize("common.cancel")}</a>
                <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
            </div>
        </form>
    `
)
