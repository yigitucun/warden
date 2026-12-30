@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.realm.domain.SubFormat
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String policyErrorMessage = null
@param String policyStatusMessage = null

<form id="realm-security-policy-form"
      method="post"
      action="/admin/realms/${realm.name()}/security-policy"
      hx-post="/admin/realms/${realm.name()}/security-policy"
      hx-target="#realm-security-policy-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-6">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(policyErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${policyErrorMessage}</section>
        </div>
    @endif


    <fieldset class="space-y-4">
        <legend class="text-sm font-semibold text-foreground">${localizer.localize("admin.realms.field.passwordPolicy")}</legend>

        <div class="grid gap-4 sm:grid-cols-2">
            <div class="space-y-2">
                <label for="realm-password-min-length" class="label">${localizer.localize("admin.realms.field.passwordMinLength")}</label>
                <input id="realm-password-min-length"
                       name="passwordMinLength"
                       type="number"
                       min="${Realm.MIN_PASSWORD_MIN_LENGTH}"
                       max="${Realm.MAX_PASSWORD_MIN_LENGTH}"
                       value="${realm.passwordMinLength()}"
                       class="input w-full tabular-nums"
                       aria-describedby="realm-password-min-length-help"
                       required>
                <p id="realm-password-min-length-help" class="text-xs text-muted-foreground">
                    ${localizer.localize("admin.realms.field.passwordMinLengthHelp", Realm.MIN_PASSWORD_MIN_LENGTH, Realm.MAX_PASSWORD_MIN_LENGTH)}
                </p>
            </div>

            <div class="space-y-2">
                <label for="realm-password-history-count" class="label">${localizer.localize("admin.realms.field.passwordHistoryCount")}</label>
                <input id="realm-password-history-count"
                       name="passwordHistoryCount"
                       type="number"
                       min="${Realm.MIN_PASSWORD_HISTORY_COUNT}"
                       max="${Realm.MAX_PASSWORD_HISTORY_COUNT}"
                       value="${realm.passwordHistoryCount()}"
                       class="input w-full tabular-nums"
                       aria-describedby="realm-password-history-count-help"
                       required>
                <p id="realm-password-history-count-help" class="text-xs text-muted-foreground">
                    ${localizer.localize("admin.realms.field.passwordHistoryCountHelp", Realm.MAX_PASSWORD_HISTORY_COUNT)}
                </p>
            </div>
        </div>

        <div class="grid gap-3 sm:grid-cols-2">
            <label class="flex items-center gap-2 text-sm text-foreground">
                <input type="checkbox"
                       class="input shrink-0"
                       name="passwordRequireUppercase"
                       value="true"
                       checked="${realm.passwordRequireUppercase()}">
                <span>${localizer.localize("admin.realms.field.passwordRequireUppercase")}</span>
            </label>
            <label class="flex items-center gap-2 text-sm text-foreground">
                <input type="checkbox"
                       class="input shrink-0"
                       name="passwordRequireLowercase"
                       value="true"
                       checked="${realm.passwordRequireLowercase()}">
                <span>${localizer.localize("admin.realms.field.passwordRequireLowercase")}</span>
            </label>
            <label class="flex items-center gap-2 text-sm text-foreground">
                <input type="checkbox"
                       class="input shrink-0"
                       name="passwordRequireDigit"
                       value="true"
                       checked="${realm.passwordRequireDigit()}">
                <span>${localizer.localize("admin.realms.field.passwordRequireDigit")}</span>
            </label>
            <label class="flex items-center gap-2 text-sm text-foreground">
                <input type="checkbox"
                       class="input shrink-0"
                       name="passwordRequireSpecial"
                       value="true"
                       checked="${realm.passwordRequireSpecial()}">
                <span>${localizer.localize("admin.realms.field.passwordRequireSpecial")}</span>
            </label>
        </div>
    </fieldset>

    <div class="border-t pt-4">
        <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between rounded-lg border bg-muted/30 p-4">
            <div class="space-y-0.5 min-w-0">
                <p class="text-sm font-semibold text-foreground">${localizer.localize("admin.realms.field.bruteForce")}</p>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.realms.security.attackProtectionLinkHelp")}</p>
            </div>
            <a href="/admin/realms/${realm.name()}/attack-protection" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                @template.tag.icon(name = "shield-alert", dataIcon = "inline-start")
                <span>${localizer.localize("admin.realms.security.manageAttackProtection")}</span>
            </a>
        </div>
    </div>

    <div class="border-t pt-4">
        <fieldset class="space-y-4">
            <legend class="text-sm font-semibold text-foreground">${localizer.localize("admin.realms.field.mfaSection")}</legend>

            <label class="flex items-start gap-2.5 text-sm text-foreground">
                <input type="checkbox"
                       class="input shrink-0 mt-0.5"
                       name="mfaRequired"
                       value="true"
                       checked="${realm.mfaRequired()}">
                <span>
                    <span class="block font-medium">${localizer.localize("admin.realms.field.mfaRequired")}</span>
                    <span class="block text-xs text-muted-foreground">${localizer.localize("admin.realms.field.mfaRequiredHelp")}</span>
                </span>
            </label>

            <label class="flex items-start gap-2.5 text-sm text-foreground">
                <input type="checkbox"
                       class="input shrink-0 mt-0.5"
                       name="passkeysEnabled"
                       value="true"
                       checked="${realm.passkeysEnabled()}">
                <span>
                    <span class="block font-medium">${localizer.localize("admin.realms.field.passkeysEnabled")}</span>
                    <span class="block text-xs text-muted-foreground">${localizer.localize("admin.realms.field.passkeysEnabledHelp")}</span>
                </span>
            </label>
        </fieldset>
    </div>

    <div class="border-t pt-4">
        <fieldset class="space-y-4">
            <legend class="text-sm font-semibold text-foreground">${localizer.localize("admin.realms.field.oauth2Section")}</legend>

            <div class="max-w-sm space-y-2">
                <label for="realm-sub-format" class="label">${localizer.localize("admin.realms.field.subFormat")}</label>
                <select id="realm-sub-format"
                        name="subFormat"
                        class="select w-full"
                        aria-describedby="realm-sub-format-help">
                    <option value="UUID" selected="${realm.subFormat() == SubFormat.UUID}">${localizer.localize("admin.realms.field.subFormat.uuid")}</option>
                    <option value="USERNAME" selected="${realm.subFormat() == SubFormat.USERNAME}">${localizer.localize("admin.realms.field.subFormat.username")}</option>
                </select>
                <p id="realm-sub-format-help" class="text-xs text-muted-foreground">
                    ${localizer.localize("admin.realms.field.subFormatHelp")}
                </p>
            </div>

            <label class="flex items-start gap-2.5 text-sm text-foreground">
                <input type="checkbox"
                       class="input shrink-0 mt-0.5"
                       name="requireNonVerifiableCallbackConfirmation"
                       value="true"
                       checked="${realm.requireNonVerifiableCallbackConfirmation()}">
                <span>
                    <span class="block font-medium">${localizer.localize("admin.realms.field.requireNonVerifiableCallbackConfirmation")}</span>
                    <span class="block text-xs text-muted-foreground">${localizer.localize("admin.realms.field.requireNonVerifiableCallbackConfirmationHelp")}</span>
                </span>
            </label>

            <div class="grid gap-4 sm:grid-cols-2 pt-2">
                <div class="space-y-2">
                    <label for="realm-device-code-ttl" class="label">${localizer.localize("admin.realms.field.deviceCodeTtlSeconds")}</label>
                    <input id="realm-device-code-ttl"
                           name="deviceCodeTtlSeconds"
                           type="number"
                           min="${Realm.MIN_DEVICE_CODE_TTL_SECONDS}"
                           max="${Realm.MAX_DEVICE_CODE_TTL_SECONDS}"
                           value="${realm.deviceCodeTtlSeconds()}"
                           class="input w-full tabular-nums"
                           aria-describedby="realm-device-code-ttl-help"
                           required>
                    <p id="realm-device-code-ttl-help" class="text-xs text-muted-foreground">
                        ${localizer.localize("admin.realms.field.deviceCodeTtlSecondsHelp", Realm.MIN_DEVICE_CODE_TTL_SECONDS, Realm.MAX_DEVICE_CODE_TTL_SECONDS)}
                    </p>
                </div>

                <div class="space-y-2">
                    <label for="realm-device-polling-interval" class="label">${localizer.localize("admin.realms.field.devicePollingIntervalSeconds")}</label>
                    <input id="realm-device-polling-interval"
                           name="devicePollingIntervalSeconds"
                           type="number"
                           min="${Realm.MIN_DEVICE_POLLING_INTERVAL_SECONDS}"
                           max="${Realm.MAX_DEVICE_POLLING_INTERVAL_SECONDS}"
                           value="${realm.devicePollingIntervalSeconds()}"
                           class="input w-full tabular-nums"
                           aria-describedby="realm-device-polling-interval-help"
                           required>
                    <p id="realm-device-polling-interval-help" class="text-xs text-muted-foreground">
                        ${localizer.localize("admin.realms.field.devicePollingIntervalSecondsHelp", Realm.MIN_DEVICE_POLLING_INTERVAL_SECONDS, Realm.MAX_DEVICE_POLLING_INTERVAL_SECONDS)}
                    </p>
                </div>
            </div>
        </fieldset>
    </div>

    <div class="flex items-center justify-end pt-2">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
