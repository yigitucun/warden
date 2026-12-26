@import java.util.Map
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection
@import com.yigitucun.warden.attackprotection.domain.TurnstilePolicy
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmAttackProtection settings
@param boolean turnstileEnabled
@param BotDetectionProvider botProvider = BotDetectionProvider.TURNSTILE
@param String turnstileSiteKey
@param boolean turnstileSecretConfigured = false
@param boolean clearTurnstileSecret = false
@param String turnstileIpAllowlist
@param TurnstilePolicy turnstileLoginPolicy
@param TurnstilePolicy turnstileSignupPolicy
@param TurnstilePolicy turnstilePasswordResetPolicy
@param String turnstileFailureThreshold
@param boolean turnstileFailOpen
@param String altchaDifficulty = "50000"
@param String altchaChallengeTtlSeconds = "300"
@param String errorMessage = null
@param Map<String, String> fieldErrors = Map.of()

!{
    boolean showThreshold = turnstileLoginPolicy == TurnstilePolicy.AFTER_FAILURES
            || turnstileSignupPolicy == TurnstilePolicy.AFTER_FAILURES
            || turnstilePasswordResetPolicy == TurnstilePolicy.AFTER_FAILURES;
    boolean isAltcha = botProvider == BotDetectionProvider.ALTCHA;
}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.attackProtection.botDetection.title"),
    content = @`
        <form method="post"
              action="/admin/realms/${realm.name()}/attack-protection/bot-detection"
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
                            <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.attackProtection.botDetection.title")}</h1>
                            @template.tag.statusBadge(
                                variant = turnstileEnabled ? "success" : "neutral",
                                label = @`${turnstileEnabled ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`,
                                statusPillKey = "turnstile-status",
                                enabledLabel = localizer.text("common.enabled"),
                                disabledLabel = localizer.text("common.disabled")
                            )
                        </div>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.bot.description")}</p>
                    </div>
                    <label for="turnstile-enabled" class="inline-flex items-center gap-2.5 shrink-0 pt-0.5 cursor-pointer">
                        <span class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.attackProtection.field.masterToggle")}</span>
                        <input id="turnstile-enabled"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0"
                               name="turnstileEnabled"
                               value="true"
                               checked="${turnstileEnabled}"
                               data-master-toggle="turnstile-status"
                               aria-label="${localizer.text("admin.attackProtection.turnstile.field.enabled")}">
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
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.section.provider")}</h2>
                </div>
                <div class="p-5 sm:p-6 space-y-5">
                    <fieldset class="fieldset">
                        <legend class="sr-only">${localizer.localize("admin.attackProtection.section.provider")}</legend>
                        <div role="radiogroup" class="grid gap-3 sm:grid-cols-2">
                            <label for="bot-provider-turnstile" class="flex">
                                <span class="field" data-orientation="horizontal">
                                    <span class="min-w-0">
                                        <strong id="bot-provider-turnstile-label" class="flex flex-wrap items-center gap-2">
                                            <span>${localizer.localize("admin.attackProtection.bot.provider.turnstile.title")}</span>
                                            <span class="badge font-mono text-[10px]" data-variant="secondary">Cloudflare</span>
                                        </strong>
                                        <span id="bot-provider-turnstile-description">${localizer.localize("admin.attackProtection.bot.provider.turnstile.short")}</span>
                                    </span>
                                    <input type="radio" class="input" id="bot-provider-turnstile" name="botProvider" value="TURNSTILE"
                                           checked="${botProvider == BotDetectionProvider.TURNSTILE}"
                                           aria-labelledby="bot-provider-turnstile-label" aria-describedby="bot-provider-turnstile-description" />
                                </span>
                            </label>
                            <label for="bot-provider-altcha" class="flex">
                                <span class="field" data-orientation="horizontal">
                                    <span class="min-w-0">
                                        <strong id="bot-provider-altcha-label" class="flex flex-wrap items-center gap-2">
                                            <span>${localizer.localize("admin.attackProtection.bot.provider.altcha.title")}</span>
                                            <span class="badge font-mono text-[10px]" data-variant="secondary">${localizer.localize("admin.attackProtection.bot.badge.selfHosted")}</span>
                                        </strong>
                                        <span id="bot-provider-altcha-description">${localizer.localize("admin.attackProtection.bot.provider.altcha.short")}</span>
                                    </span>
                                    <input type="radio" class="input" id="bot-provider-altcha" name="botProvider" value="ALTCHA"
                                           checked="${botProvider == BotDetectionProvider.ALTCHA}"
                                           aria-labelledby="bot-provider-altcha-label" aria-describedby="bot-provider-altcha-description" />
                                </span>
                            </label>
                            <label for="bot-provider-recaptcha" class="flex">
                                <span class="field" data-orientation="horizontal">
                                    <span class="min-w-0">
                                        <strong id="bot-provider-recaptcha-label" class="flex flex-wrap items-center gap-2">
                                            <span>${localizer.localize("admin.attackProtection.bot.provider.recaptcha.title")}</span>
                                            <span class="badge font-mono text-[10px]" data-variant="secondary">Google</span>
                                        </strong>
                                        <span id="bot-provider-recaptcha-description">${localizer.localize("admin.attackProtection.bot.provider.recaptcha.short")}</span>
                                    </span>
                                    <input type="radio" class="input" id="bot-provider-recaptcha" name="botProvider" value="RECAPTCHA_V2"
                                           checked="${botProvider == BotDetectionProvider.RECAPTCHA_V2}"
                                           aria-labelledby="bot-provider-recaptcha-label" aria-describedby="bot-provider-recaptcha-description" />
                                </span>
                            </label>
                            <label for="bot-provider-hcaptcha" class="flex">
                                <span class="field" data-orientation="horizontal">
                                    <span class="min-w-0">
                                        <strong id="bot-provider-hcaptcha-label" class="flex flex-wrap items-center gap-2">
                                            <span>${localizer.localize("admin.attackProtection.bot.provider.hcaptcha.title")}</span>
                                            <span class="badge font-mono text-[10px]" data-variant="secondary">hCaptcha</span>
                                        </strong>
                                        <span id="bot-provider-hcaptcha-description">${localizer.localize("admin.attackProtection.bot.provider.hcaptcha.short")}</span>
                                    </span>
                                    <input type="radio" class="input" id="bot-provider-hcaptcha" name="botProvider" value="HCAPTCHA"
                                           checked="${botProvider == BotDetectionProvider.HCAPTCHA}"
                                           aria-labelledby="bot-provider-hcaptcha-label" aria-describedby="bot-provider-hcaptcha-description" />
                                </span>
                            </label>
                        </div>
                    </fieldset>

                    <hr class="border-border">

                    <div class="grid gap-4 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
                        <div class="space-y-1.5 min-w-0">
                            <div class="${botProvider == BotDetectionProvider.TURNSTILE ? "" : "hidden"}" data-reveal-for-radio="botProvider" data-reveal-value="TURNSTILE">
                                <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.bot.provider.turnstile.title")}</h3>
                                <p class="text-xs text-muted-foreground mt-1">${localizer.localize("admin.attackProtection.turnstile.provider.description")}</p>
                            </div>
                            <div class="${botProvider == BotDetectionProvider.ALTCHA ? "" : "hidden"}" data-reveal-for-radio="botProvider" data-reveal-value="ALTCHA">
                                <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.bot.provider.altcha.title")}</h3>
                                <p class="text-xs text-muted-foreground mt-1">${localizer.localize("admin.attackProtection.bot.provider.altcha.description")}</p>
                            </div>
                            <div class="${botProvider == BotDetectionProvider.RECAPTCHA_V2 ? "" : "hidden"}" data-reveal-for-radio="botProvider" data-reveal-value="RECAPTCHA_V2">
                                <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.bot.provider.recaptcha.title")}</h3>
                                <p class="text-xs text-muted-foreground mt-1">${localizer.localize("admin.attackProtection.bot.provider.recaptcha.description")}</p>
                            </div>
                            <div class="${botProvider == BotDetectionProvider.HCAPTCHA ? "" : "hidden"}" data-reveal-for-radio="botProvider" data-reveal-value="HCAPTCHA">
                                <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.bot.provider.hcaptcha.title")}</h3>
                                <p class="text-xs text-muted-foreground mt-1">${localizer.localize("admin.attackProtection.bot.provider.hcaptcha.description")}</p>
                            </div>
                        </div>

                        <div class="space-y-4 min-w-0">
                            <div class="space-y-4 ${isAltcha ? "hidden" : ""}"
                                 data-reveal-any-radio="botProvider"
                                 data-reveal-value="TURNSTILE,RECAPTCHA_V2,HCAPTCHA"
                                 data-disable-when-hidden="true">
                                <div class="space-y-2">
                                    <label for="turnstile-site-key" class="label">${localizer.localize("admin.attackProtection.turnstile.field.siteKey")}</label>
                                    <input id="turnstile-site-key"
                                           name="turnstileSiteKey"
                                           type="text"
                                           value="${turnstileSiteKey}"
                                           disabled="${isAltcha}"
                                           class="input w-full font-mono text-xs"
                                           placeholder="${localizer.text("admin.attackProtection.bot.field.siteKeyPlaceholder")}"
                                           maxlength="${RealmAttackProtection.MAX_TURNSTILE_SITE_KEY_LENGTH}"
                                           autocomplete="off">
                                    @if(fieldErrors.containsKey("turnstileSiteKey"))
                                        <p class="text-xs text-destructive">${fieldErrors.get("turnstileSiteKey")}</p>
                                    @endif
                                </div>

                                <div class="space-y-2">
                                    <div class="flex items-center justify-between gap-2">
                                        <label for="turnstile-secret-key" class="label">${localizer.localize("admin.attackProtection.turnstile.field.secretKey")}</label>
                                        @if(turnstileSecretConfigured)
                                            <span data-reveal-for-radio="botProvider" data-reveal-value="${botProvider.name()}">
                                                @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("admin.attackProtection.turnstile.configured")}`)
                                            </span>
                                        @endif
                                    </div>
                                    <input id="turnstile-secret-key"
                                           name="turnstileSecretKey"
                                           type="password"
                                           value=""
                                           disabled="${isAltcha}"
                                           class="input w-full font-mono text-xs"
                                           placeholder="${turnstileSecretConfigured ? localizer.text("admin.attackProtection.turnstile.field.secretKeyPlaceholderSaved") : localizer.text("admin.attackProtection.turnstile.field.secretKeyPlaceholder")}"
                                           autocomplete="new-password">
                                    @if(fieldErrors.containsKey("turnstileSecretKey"))
                                        <p class="text-xs text-destructive">${fieldErrors.get("turnstileSecretKey")}</p>
                                    @else
                                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.turnstile.field.secretKeyHelp")}</p>
                                    @endif
                                    @if(turnstileSecretConfigured)
                                        <label class="flex items-center gap-2 text-xs text-muted-foreground pt-1"
                                               data-reveal-for-radio="botProvider"
                                               data-reveal-value="${botProvider.name()}"
                                               data-disable-when-hidden="true">
                                            <input type="checkbox"
                                                   class="input shrink-0"
                                                   name="clearTurnstileSecret"
                                                   value="true"
                                                   disabled="${isAltcha}"
                                                   checked="${clearTurnstileSecret}">
                                            <span>${localizer.localize("admin.attackProtection.turnstile.field.clearSecret")}</span>
                                        </label>
                                    @endif
                                </div>
                            </div>

                            <div class="space-y-4 ${isAltcha ? "" : "hidden"}"
                                 data-reveal-for-radio="botProvider"
                                 data-reveal-value="ALTCHA"
                                 data-disable-when-hidden="true">
                                <div class="grid gap-4 sm:grid-cols-2">
                                    <div class="space-y-2">
                                        <label for="altcha-difficulty" class="label">${localizer.localize("admin.attackProtection.altcha.field.difficulty")}</label>
                                        <input id="altcha-difficulty"
                                               name="altchaDifficulty"
                                               type="number"
                                               min="${RealmAttackProtection.MIN_ALTCHA_DIFFICULTY}"
                                               max="${RealmAttackProtection.MAX_ALTCHA_DIFFICULTY}"
                                               value="${altchaDifficulty}"
                                               disabled="${!isAltcha}"
                                               class="input w-full tabular-nums">
                                        @if(fieldErrors.containsKey("altchaDifficulty"))
                                            <p class="text-xs text-destructive">${fieldErrors.get("altchaDifficulty")}</p>
                                        @else
                                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.altcha.field.difficultyHelp", RealmAttackProtection.MIN_ALTCHA_DIFFICULTY, RealmAttackProtection.MAX_ALTCHA_DIFFICULTY)}</p>
                                        @endif
                                    </div>
                                    <div class="space-y-2">
                                        <label for="altcha-ttl" class="label">${localizer.localize("admin.attackProtection.altcha.field.ttl")}</label>
                                        <input id="altcha-ttl"
                                               name="altchaChallengeTtlSeconds"
                                               type="number"
                                               min="${RealmAttackProtection.MIN_ALTCHA_TTL_SECONDS}"
                                               max="${RealmAttackProtection.MAX_ALTCHA_TTL_SECONDS}"
                                               value="${altchaChallengeTtlSeconds}"
                                               disabled="${!isAltcha}"
                                               class="input w-full tabular-nums">
                                        @if(fieldErrors.containsKey("altchaChallengeTtlSeconds"))
                                            <p class="text-xs text-destructive">${fieldErrors.get("altchaChallengeTtlSeconds")}</p>
                                        @else
                                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.altcha.field.ttlHelp", RealmAttackProtection.MIN_ALTCHA_TTL_SECONDS, RealmAttackProtection.MAX_ALTCHA_TTL_SECONDS)}</p>
                                        @endif
                                    </div>
                                </div>
                                <div class="flex items-start gap-2.5 rounded-lg border border-border bg-muted/40 p-3 text-xs text-muted-foreground">
                                    @template.tag.icon(name = "info", className = "size-4 shrink-0 mt-0.5")
                                    <span>${localizer.localize("admin.attackProtection.altcha.httpsNote")}</span>
                                </div>
                            </div>

                            <div class="flex items-center gap-2 pt-1">
                                <button type="button"
                                        class="btn"
                                        data-variant="outline"
                                        hx-post="/admin/realms/${realm.name()}/attack-protection/bot-detection/test"
                                        hx-target="#bot-test-result"
                                        hx-swap="outerHTML"
                                        hx-headers='{"${layout.csrfHeaderName()}": "${layout.csrfToken()}"}'>
                                    @template.tag.icon(name = "activity", dataIcon = "inline-start")
                                    <span>${localizer.localize("admin.attackProtection.bot.action.test")}</span>
                                </button>
                                <span class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.bot.test.hint")}</span>
                            </div>
                            <div id="bot-test-result"></div>
                        </div>
                    </div>
                </div>
            </section>

            <section class="rounded-xl border border-border bg-card overflow-hidden">
                <div class="border-b border-border px-5 py-4 sm:px-6">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.section.detection")}</h2>
                </div>
                <div class="grid gap-4 p-5 sm:p-6 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
                    <div class="space-y-1">
                        <label for="turnstile-ip-allowlist" class="text-sm font-medium text-foreground">
                            ${localizer.localize("admin.attackProtection.field.ipAllowlist")}
                        </label>
                        <p class="text-xs text-muted-foreground">
                            ${localizer.localize("admin.attackProtection.turnstile.field.ipAllowlistHelp")}
                        </p>
                    </div>
                    <div class="space-y-2 min-w-0">
                        <textarea id="turnstile-ip-allowlist"
                                  name="turnstileIpAllowlist"
                                  rows="3"
                                  class="textarea w-full font-mono text-xs"
                                  placeholder="${localizer.text("admin.attackProtection.field.ipAllowlistPlaceholder")}"
                                  aria-describedby="turnstile-ip-allowlist-help">${turnstileIpAllowlist}</textarea>
                        @if(fieldErrors.containsKey("turnstileIpAllowlist"))
                            <p class="text-xs text-destructive">${fieldErrors.get("turnstileIpAllowlist")}</p>
                        @else
                            <p id="turnstile-ip-allowlist-help" class="text-xs text-muted-foreground">
                                ${localizer.localize("admin.attackProtection.field.ipAllowlistFormatHelp")}
                            </p>
                        @endif
                    </div>
                </div>
            </section>

            <section class="rounded-xl border border-border bg-card overflow-hidden">
                <div class="border-b border-border px-5 py-4 sm:px-6">
                    <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.section.response")}</h2>
                </div>
                <div class="divide-y divide-border">
                    <div class="p-5 sm:p-6">
                        <label for="turnstile-fail-open" class="flex">
                            <span class="field" data-orientation="horizontal">
                                <span class="min-w-0">
                                    <strong id="turnstile-fail-open-label">${localizer.localize("admin.attackProtection.field.failOpen")}</strong>
                                    <span id="turnstile-fail-open-description">${localizer.localize("admin.attackProtection.turnstile.field.failOpenHelp")}</span>
                                </span>
                                <input id="turnstile-fail-open"
                                       type="checkbox"
                                       role="switch"
                                       class="input"
                                       name="turnstileFailOpen"
                                       value="true"
                                       checked="${turnstileFailOpen}"
                                       aria-labelledby="turnstile-fail-open-label"
                                       aria-describedby="turnstile-fail-open-description" />
                            </span>
                        </label>
                    </div>

                    <div class="${showThreshold ? "" : "hidden"}"
                         data-reveal-any-radio="turnstileLoginPolicy,turnstileSignupPolicy,turnstilePasswordResetPolicy"
                         data-reveal-value="AFTER_FAILURES"
                         data-disable-when-hidden="true">
                        <div class="grid gap-4 p-5 sm:p-6 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
                            <div class="space-y-1">
                                <label for="turnstile-failure-threshold" class="text-sm font-medium text-foreground">
                                    ${localizer.localize("admin.attackProtection.turnstile.field.threshold")}
                                </label>
                                <p class="text-xs text-muted-foreground">
                                    ${localizer.localize("admin.attackProtection.turnstile.field.thresholdHelp", RealmAttackProtection.MIN_TURNSTILE_FAILURE_THRESHOLD, RealmAttackProtection.MAX_TURNSTILE_FAILURE_THRESHOLD)}
                                </p>
                            </div>
                            <div class="max-w-xs space-y-2">
                                <input id="turnstile-failure-threshold"
                                       name="turnstileFailureThreshold"
                                       type="number"
                                       min="${RealmAttackProtection.MIN_TURNSTILE_FAILURE_THRESHOLD}"
                                       max="${RealmAttackProtection.MAX_TURNSTILE_FAILURE_THRESHOLD}"
                                       value="${turnstileFailureThreshold}"
                                       disabled="${!showThreshold}"
                                       class="input w-full tabular-nums"
                                       required>
                                @if(fieldErrors.containsKey("turnstileFailureThreshold"))
                                    <p class="text-xs text-destructive">${fieldErrors.get("turnstileFailureThreshold")}</p>
                                @endif
                            </div>
                        </div>
                    </div>

                    <div class="grid gap-4 p-5 sm:p-6 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
                        <div class="space-y-1">
                            <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.turnstile.flow.loginTitle")}</h3>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.turnstile.flow.loginHelp")}</p>
                        </div>
                        <fieldset class="fieldset min-w-0">
                            <legend class="sr-only">${localizer.localize("admin.attackProtection.turnstile.flow.loginTitle")}</legend>
                            <div role="radiogroup" class="grid gap-2.5 lg:grid-cols-3">
                                <label for="bot-login-never" class="flex">
                                    <span class="field" data-orientation="horizontal">
                                        <span class="min-w-0">
                                            <strong id="bot-login-never-label">${localizer.localize("admin.attackProtection.turnstile.policy.never")}</strong>
                                            <span id="bot-login-never-description">${localizer.localize("admin.attackProtection.turnstile.policy.neverHelp")}</span>
                                        </span>
                                        <input type="radio" class="input" id="bot-login-never" name="turnstileLoginPolicy" value="NEVER"
                                               checked="${turnstileLoginPolicy == TurnstilePolicy.NEVER}"
                                               aria-labelledby="bot-login-never-label" aria-describedby="bot-login-never-description" />
                                    </span>
                                </label>
                                <label for="bot-login-after" class="flex">
                                    <span class="field" data-orientation="horizontal">
                                        <span class="min-w-0">
                                            <strong id="bot-login-after-label">${localizer.localize("admin.attackProtection.turnstile.policy.afterFailures")}</strong>
                                            <span id="bot-login-after-description">${localizer.localize("admin.attackProtection.turnstile.policy.afterFailuresHelp")}</span>
                                        </span>
                                        <input type="radio" class="input" id="bot-login-after" name="turnstileLoginPolicy" value="AFTER_FAILURES"
                                               checked="${turnstileLoginPolicy == TurnstilePolicy.AFTER_FAILURES}"
                                               aria-labelledby="bot-login-after-label" aria-describedby="bot-login-after-description" />
                                    </span>
                                </label>
                                <label for="bot-login-always" class="flex">
                                    <span class="field" data-orientation="horizontal">
                                        <span class="min-w-0">
                                            <strong id="bot-login-always-label">${localizer.localize("admin.attackProtection.turnstile.policy.always")}</strong>
                                            <span id="bot-login-always-description">${localizer.localize("admin.attackProtection.turnstile.policy.alwaysHelp")}</span>
                                        </span>
                                        <input type="radio" class="input" id="bot-login-always" name="turnstileLoginPolicy" value="ALWAYS"
                                               checked="${turnstileLoginPolicy == TurnstilePolicy.ALWAYS}"
                                               aria-labelledby="bot-login-always-label" aria-describedby="bot-login-always-description" />
                                    </span>
                                </label>
                            </div>
                            @if(fieldErrors.containsKey("turnstileLoginPolicy"))
                                <p class="text-xs text-destructive">${fieldErrors.get("turnstileLoginPolicy")}</p>
                            @endif
                        </fieldset>
                    </div>

                    <div class="grid gap-4 p-5 sm:p-6 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
                        <div class="space-y-1">
                            <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.turnstile.flow.signupTitle")}</h3>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.turnstile.flow.signupHelp")}</p>
                        </div>
                        <fieldset class="fieldset min-w-0">
                            <legend class="sr-only">${localizer.localize("admin.attackProtection.turnstile.flow.signupTitle")}</legend>
                            <div role="radiogroup" class="grid gap-2.5 lg:grid-cols-3">
                                <label for="bot-signup-never" class="flex">
                                    <span class="field" data-orientation="horizontal">
                                        <span class="min-w-0">
                                            <strong id="bot-signup-never-label">${localizer.localize("admin.attackProtection.turnstile.policy.never")}</strong>
                                            <span id="bot-signup-never-description">${localizer.localize("admin.attackProtection.turnstile.policy.neverHelp")}</span>
                                        </span>
                                        <input type="radio" class="input" id="bot-signup-never" name="turnstileSignupPolicy" value="NEVER"
                                               checked="${turnstileSignupPolicy == TurnstilePolicy.NEVER}"
                                               aria-labelledby="bot-signup-never-label" aria-describedby="bot-signup-never-description" />
                                    </span>
                                </label>
                                <label for="bot-signup-after" class="flex">
                                    <span class="field" data-orientation="horizontal">
                                        <span class="min-w-0">
                                            <strong id="bot-signup-after-label">${localizer.localize("admin.attackProtection.turnstile.policy.afterFailures")}</strong>
                                            <span id="bot-signup-after-description">${localizer.localize("admin.attackProtection.turnstile.policy.afterFailuresHelp")}</span>
                                        </span>
                                        <input type="radio" class="input" id="bot-signup-after" name="turnstileSignupPolicy" value="AFTER_FAILURES"
                                               checked="${turnstileSignupPolicy == TurnstilePolicy.AFTER_FAILURES}"
                                               aria-labelledby="bot-signup-after-label" aria-describedby="bot-signup-after-description" />
                                    </span>
                                </label>
                                <label for="bot-signup-always" class="flex">
                                    <span class="field" data-orientation="horizontal">
                                        <span class="min-w-0">
                                            <strong id="bot-signup-always-label">${localizer.localize("admin.attackProtection.turnstile.policy.always")}</strong>
                                            <span id="bot-signup-always-description">${localizer.localize("admin.attackProtection.turnstile.policy.alwaysHelp")}</span>
                                        </span>
                                        <input type="radio" class="input" id="bot-signup-always" name="turnstileSignupPolicy" value="ALWAYS"
                                               checked="${turnstileSignupPolicy == TurnstilePolicy.ALWAYS}"
                                               aria-labelledby="bot-signup-always-label" aria-describedby="bot-signup-always-description" />
                                    </span>
                                </label>
                            </div>
                            @if(fieldErrors.containsKey("turnstileSignupPolicy"))
                                <p class="text-xs text-destructive">${fieldErrors.get("turnstileSignupPolicy")}</p>
                            @endif
                        </fieldset>
                    </div>

                    <div class="grid gap-4 p-5 sm:p-6 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
                        <div class="space-y-1">
                            <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.turnstile.flow.passwordResetTitle")}</h3>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.turnstile.flow.passwordResetHelp")}</p>
                        </div>
                        <fieldset class="fieldset min-w-0">
                            <legend class="sr-only">${localizer.localize("admin.attackProtection.turnstile.flow.passwordResetTitle")}</legend>
                            <div role="radiogroup" class="grid gap-2.5 lg:grid-cols-3">
                                <label for="bot-reset-never" class="flex">
                                    <span class="field" data-orientation="horizontal">
                                        <span class="min-w-0">
                                            <strong id="bot-reset-never-label">${localizer.localize("admin.attackProtection.turnstile.policy.never")}</strong>
                                            <span id="bot-reset-never-description">${localizer.localize("admin.attackProtection.turnstile.policy.neverHelp")}</span>
                                        </span>
                                        <input type="radio" class="input" id="bot-reset-never" name="turnstilePasswordResetPolicy" value="NEVER"
                                               checked="${turnstilePasswordResetPolicy == TurnstilePolicy.NEVER}"
                                               aria-labelledby="bot-reset-never-label" aria-describedby="bot-reset-never-description" />
                                    </span>
                                </label>
                                <label for="bot-reset-after" class="flex">
                                    <span class="field" data-orientation="horizontal">
                                        <span class="min-w-0">
                                            <strong id="bot-reset-after-label">${localizer.localize("admin.attackProtection.turnstile.policy.afterFailures")}</strong>
                                            <span id="bot-reset-after-description">${localizer.localize("admin.attackProtection.turnstile.policy.afterFailuresHelp")}</span>
                                        </span>
                                        <input type="radio" class="input" id="bot-reset-after" name="turnstilePasswordResetPolicy" value="AFTER_FAILURES"
                                               checked="${turnstilePasswordResetPolicy == TurnstilePolicy.AFTER_FAILURES}"
                                               aria-labelledby="bot-reset-after-label" aria-describedby="bot-reset-after-description" />
                                    </span>
                                </label>
                                <label for="bot-reset-always" class="flex">
                                    <span class="field" data-orientation="horizontal">
                                        <span class="min-w-0">
                                            <strong id="bot-reset-always-label">${localizer.localize("admin.attackProtection.turnstile.policy.always")}</strong>
                                            <span id="bot-reset-always-description">${localizer.localize("admin.attackProtection.turnstile.policy.alwaysHelp")}</span>
                                        </span>
                                        <input type="radio" class="input" id="bot-reset-always" name="turnstilePasswordResetPolicy" value="ALWAYS"
                                               checked="${turnstilePasswordResetPolicy == TurnstilePolicy.ALWAYS}"
                                               aria-labelledby="bot-reset-always-label" aria-describedby="bot-reset-always-description" />
                                    </span>
                                </label>
                            </div>
                            @if(fieldErrors.containsKey("turnstilePasswordResetPolicy"))
                                <p class="text-xs text-destructive">${fieldErrors.get("turnstilePasswordResetPolicy")}</p>
                            @endif
                        </fieldset>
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
