@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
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

    @if(policyStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${policyStatusMessage}</section>
        </div>
    @endif

    <fieldset class="space-y-4">
        <legend class="text-sm font-semibold text-foreground">${localizer.localize("admin.realms.field.passwordPolicy")}</legend>

        <div class="max-w-xs space-y-2">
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
        <fieldset class="space-y-4">
            <legend class="text-sm font-semibold text-foreground">${localizer.localize("admin.realms.field.bruteForce")}</legend>

            <label class="flex items-start gap-2.5 text-sm text-foreground">
                <input type="checkbox"
                       class="input shrink-0 mt-0.5"
                       name="bruteForceEnabled"
                       value="true"
                       checked="${realm.bruteForceEnabled()}">
                <span>
                    <span class="block font-medium">${localizer.localize("admin.realms.field.bruteForceEnabled")}</span>
                    <span class="block text-xs text-muted-foreground">${localizer.localize("admin.realms.field.bruteForceEnabledHelp")}</span>
                </span>
            </label>

            <div class="grid gap-4 sm:grid-cols-2">
                <div class="space-y-2">
                    <label for="realm-max-login-failures" class="label">${localizer.localize("admin.realms.field.maxLoginFailures")}</label>
                    <input id="realm-max-login-failures"
                           name="maxLoginFailures"
                           type="number"
                           min="${Realm.MIN_MAX_LOGIN_FAILURES}"
                           max="${Realm.MAX_MAX_LOGIN_FAILURES}"
                           value="${realm.maxLoginFailures()}"
                           class="input w-full tabular-nums"
                           aria-describedby="realm-max-login-failures-help"
                           required>
                    <p id="realm-max-login-failures-help" class="text-xs text-muted-foreground">
                        ${localizer.localize("admin.realms.field.maxLoginFailuresHelp", Realm.MIN_MAX_LOGIN_FAILURES, Realm.MAX_MAX_LOGIN_FAILURES)}
                    </p>
                </div>

                <div class="space-y-2">
                    <label for="realm-lockout-duration" class="label">${localizer.localize("admin.realms.field.lockoutDurationSeconds")}</label>
                    <input id="realm-lockout-duration"
                           name="lockoutDurationSeconds"
                           type="number"
                           min="${Realm.MIN_LOCKOUT_DURATION_SECONDS}"
                           max="${Realm.MAX_LOCKOUT_DURATION_SECONDS}"
                           value="${realm.lockoutDurationSeconds()}"
                           class="input w-full tabular-nums"
                           aria-describedby="realm-lockout-duration-help"
                           required>
                    <p id="realm-lockout-duration-help" class="text-xs text-muted-foreground">
                        ${localizer.localize("admin.realms.field.lockoutDurationSecondsHelp", Realm.MIN_LOCKOUT_DURATION_SECONDS, Realm.MAX_LOCKOUT_DURATION_SECONDS)}
                    </p>
                </div>
            </div>
        </fieldset>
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

    <div class="flex items-center justify-end pt-2">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
