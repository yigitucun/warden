@import java.util.Map
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.attackprotection.domain.IpThrottleMode
@import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmAttackProtection settings
@param boolean ipThrottleEnabled
@param IpThrottleMode ipThrottleMode
@param boolean ipThrottleUseCustom
@param String ipDistinctUsernamesThreshold
@param String ipMaxFailedAttempts
@param String ipThrottleWindowSeconds
@param String ipBlockDurationSeconds
@param String ipThrottleAllowlist
@param String errorMessage = null
@param Map<String, String> fieldErrors = Map.of()

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.attackProtection.ipThrottle.title"),
    content = @`
        <form method="post"
              action="/admin/realms/${realm.name()}/attack-protection/ip-throttling"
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
                            <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.attackProtection.ipThrottle.title")}</h1>
                            <span data-status-pill="ip-throttle-status"
                                  data-enabled-label="${localizer.text("common.enabled")}"
                                  data-disabled-label="${localizer.text("common.disabled")}"
                                  class="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted/40 px-2.5 py-0.5 text-xs font-medium text-foreground">
                                <span data-status-dot class="size-2 rounded-full ${ipThrottleEnabled ? "bg-emerald-500" : "bg-muted-foreground/40"}" aria-hidden="true"></span>
                                <span data-status-label>${ipThrottleEnabled ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}</span>
                            </span>
                        </div>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.ipThrottle.description")}</p>
                    </div>
                    <label for="ip-throttle-enabled" class="inline-flex items-center gap-2.5 shrink-0 pt-0.5 cursor-pointer">
                        <span class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.attackProtection.field.masterToggle")}</span>
                        <input id="ip-throttle-enabled"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0"
                               name="ipThrottleEnabled"
                               value="true"
                               checked="${ipThrottleEnabled}"
                               data-master-toggle="ip-throttle-status"
                               aria-label="${localizer.text("admin.attackProtection.ipThrottle.field.enabled")}">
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
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.ipThrottle.section.mode")}</h2>
                </div>
                <div class="p-5 sm:p-6">
                    <fieldset class="space-y-2">
                        <legend class="sr-only">${localizer.localize("admin.attackProtection.ipThrottle.section.mode")}</legend>
                        <div class="grid gap-3 sm:grid-cols-2" data-radio-card-group="ipThrottleMode">
                            <label class="warden-radio-card" data-radio-card data-checked="${ipThrottleMode == IpThrottleMode.MONITORING ? "true" : "false"}">
                                <input type="radio" class="sr-only" name="ipThrottleMode" value="MONITORING" checked="${ipThrottleMode == IpThrottleMode.MONITORING}">
                                <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.ipThrottle.mode.monitoring")}</span>
                                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.ipThrottle.mode.monitoringHelp")}</span>
                            </label>
                            <label class="warden-radio-card" data-radio-card data-checked="${ipThrottleMode == IpThrottleMode.ACTIVE ? "true" : "false"}">
                                <input type="radio" class="sr-only" name="ipThrottleMode" value="ACTIVE" checked="${ipThrottleMode == IpThrottleMode.ACTIVE}">
                                <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.ipThrottle.mode.active")}</span>
                                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.ipThrottle.mode.activeHelp")}</span>
                            </label>
                        </div>
                        @if(fieldErrors.containsKey("ipThrottleMode"))
                            <p class="text-xs text-destructive">${fieldErrors.get("ipThrottleMode")}</p>
                        @endif
                    </fieldset>
                </div>
            </section>

            <section class="rounded-xl border border-border bg-card overflow-hidden">
                <div class="border-b border-border px-5 py-4 sm:px-6">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.section.detection")}</h2>
                </div>
                <div class="divide-y divide-border">
                    <div class="grid gap-4 p-5 sm:p-6 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
                        <div class="space-y-1">
                            <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.ipThrottle.field.thresholds")}</h3>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.ipThrottle.field.thresholdsHelp")}</p>
                        </div>
                        <div class="space-y-4 min-w-0">
                            <fieldset class="space-y-2">
                                <legend class="sr-only">${localizer.localize("admin.attackProtection.ipThrottle.field.thresholds")}</legend>
                                <div class="grid gap-3 sm:grid-cols-2" data-radio-card-group="ipThrottleUseCustom">
                                    <label class="warden-radio-card" data-radio-card data-checked="${!ipThrottleUseCustom ? "true" : "false"}">
                                        <input type="radio" class="sr-only" name="ipThrottleUseCustom" value="false" checked="${!ipThrottleUseCustom}">
                                        <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.preset.default")}</span>
                                        <span class="block text-xs text-muted-foreground tabular-nums">
                                            ${localizer.localize("admin.attackProtection.ipThrottle.preset.defaultSummary",
                                                RealmAttackProtection.DEFAULT_IP_DISTINCT_USERNAMES_THRESHOLD,
                                                RealmAttackProtection.DEFAULT_IP_MAX_FAILED_ATTEMPTS,
                                                RealmAttackProtection.DEFAULT_IP_THROTTLE_WINDOW_SECONDS,
                                                RealmAttackProtection.DEFAULT_IP_BLOCK_DURATION_SECONDS)}
                                        </span>
                                    </label>
                                    <label class="warden-radio-card" data-radio-card data-checked="${ipThrottleUseCustom ? "true" : "false"}">
                                        <input type="radio" class="sr-only" name="ipThrottleUseCustom" value="true" checked="${ipThrottleUseCustom}">
                                        <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.preset.custom")}</span>
                                        <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.ipThrottle.preset.customHelp")}</span>
                                    </label>
                                </div>
                            </fieldset>

                            <div class="grid gap-4 sm:grid-cols-2 ${ipThrottleUseCustom ? "" : "hidden"}"
                                 data-reveal-for-radio="ipThrottleUseCustom"
                                 data-reveal-value="true"
                                 data-disable-when-hidden="true">
                                <div class="space-y-2">
                                    <label for="ip-distinct-usernames" class="label">${localizer.localize("admin.attackProtection.ipThrottle.field.distinctUsernames")}</label>
                                    <input id="ip-distinct-usernames"
                                           name="ipDistinctUsernamesThreshold"
                                           type="number"
                                           min="${RealmAttackProtection.MIN_IP_DISTINCT_USERNAMES_THRESHOLD}"
                                           max="${RealmAttackProtection.MAX_IP_DISTINCT_USERNAMES_THRESHOLD}"
                                           value="${ipDistinctUsernamesThreshold}"
                                           disabled="${!ipThrottleUseCustom}"
                                           class="input w-full tabular-nums"
                                           required>
                                    @if(fieldErrors.containsKey("ipDistinctUsernamesThreshold"))
                                        <p class="text-xs text-destructive">${fieldErrors.get("ipDistinctUsernamesThreshold")}</p>
                                    @endif
                                </div>

                                <div class="space-y-2">
                                    <label for="ip-max-failed-attempts" class="label">${localizer.localize("admin.attackProtection.ipThrottle.field.maxFailedAttempts")}</label>
                                    <input id="ip-max-failed-attempts"
                                           name="ipMaxFailedAttempts"
                                           type="number"
                                           min="${RealmAttackProtection.MIN_IP_MAX_FAILED_ATTEMPTS}"
                                           max="${RealmAttackProtection.MAX_IP_MAX_FAILED_ATTEMPTS}"
                                           value="${ipMaxFailedAttempts}"
                                           disabled="${!ipThrottleUseCustom}"
                                           class="input w-full tabular-nums"
                                           required>
                                    @if(fieldErrors.containsKey("ipMaxFailedAttempts"))
                                        <p class="text-xs text-destructive">${fieldErrors.get("ipMaxFailedAttempts")}</p>
                                    @endif
                                </div>

                                <div class="space-y-2">
                                    <label for="ip-throttle-window" class="label">${localizer.localize("admin.attackProtection.ipThrottle.field.windowSeconds")}</label>
                                    <input id="ip-throttle-window"
                                           name="ipThrottleWindowSeconds"
                                           type="number"
                                           min="${RealmAttackProtection.MIN_IP_THROTTLE_WINDOW_SECONDS}"
                                           max="${RealmAttackProtection.MAX_IP_THROTTLE_WINDOW_SECONDS}"
                                           value="${ipThrottleWindowSeconds}"
                                           disabled="${!ipThrottleUseCustom}"
                                           class="input w-full tabular-nums"
                                           required>
                                    @if(fieldErrors.containsKey("ipThrottleWindowSeconds"))
                                        <p class="text-xs text-destructive">${fieldErrors.get("ipThrottleWindowSeconds")}</p>
                                    @endif
                                </div>

                                <div class="space-y-2">
                                    <label for="ip-block-duration" class="label">${localizer.localize("admin.attackProtection.ipThrottle.field.blockDurationSeconds")}</label>
                                    <input id="ip-block-duration"
                                           name="ipBlockDurationSeconds"
                                           type="number"
                                           min="${RealmAttackProtection.MIN_IP_BLOCK_DURATION_SECONDS}"
                                           max="${RealmAttackProtection.MAX_IP_BLOCK_DURATION_SECONDS}"
                                           value="${ipBlockDurationSeconds}"
                                           disabled="${!ipThrottleUseCustom}"
                                           class="input w-full tabular-nums"
                                           required>
                                    @if(fieldErrors.containsKey("ipBlockDurationSeconds"))
                                        <p class="text-xs text-destructive">${fieldErrors.get("ipBlockDurationSeconds")}</p>
                                    @endif
                                </div>
                            </div>
                        </div>
                    </div>

                    <div class="grid gap-4 p-5 sm:p-6 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
                        <div class="space-y-1">
                            <label for="ip-throttle-allowlist" class="text-sm font-medium text-foreground">
                                ${localizer.localize("admin.attackProtection.field.ipAllowlist")}
                            </label>
                            <p class="text-xs text-muted-foreground">
                                ${localizer.localize("admin.attackProtection.ipThrottle.field.ipAllowlistHelp")}
                            </p>
                        </div>
                        <div class="space-y-2 min-w-0">
                            <textarea id="ip-throttle-allowlist"
                                      name="ipThrottleAllowlist"
                                      rows="4"
                                      class="textarea w-full font-mono text-xs"
                                      placeholder="${localizer.text("admin.attackProtection.field.ipAllowlistPlaceholder")}"
                                      aria-describedby="ip-throttle-allowlist-help">${ipThrottleAllowlist}</textarea>
                            @if(fieldErrors.containsKey("ipThrottleAllowlist"))
                                <p class="text-xs text-destructive">${fieldErrors.get("ipThrottleAllowlist")}</p>
                            @else
                                <p id="ip-throttle-allowlist-help" class="text-xs text-muted-foreground">
                                    ${localizer.localize("admin.attackProtection.field.ipAllowlistFormatHelp")}
                                </p>
                            @endif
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
