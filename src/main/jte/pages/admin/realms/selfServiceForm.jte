@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.AccessMode
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String selfServiceStatusMessage = null

!{
    AccessMode currentMode = realm.accessMode() != null ? realm.accessMode() : AccessMode.INVITE_ONLY;
}

<form id="realm-self-service-form"
      method="post"
      action="/admin/realms/${realm.name()}/self-service"
      hx-post="/admin/realms/${realm.name()}/self-service"
      hx-target="#realm-self-service-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-5">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    <fieldset class="fieldset space-y-2">
        <legend class="text-sm font-medium text-foreground">${localizer.localize("admin.accessMode.label")}</legend>
        <div role="radiogroup" class="grid gap-3 sm:grid-cols-3">
            <label for="access-mode-open" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="access-mode-open-label">${localizer.localize("admin.accessMode.open.title")}</strong>
                        <span id="access-mode-open-desc">${localizer.localize("admin.accessMode.open.description")}</span>
                    </span>
                    <input id="access-mode-open"
                           type="radio"
                           class="input"
                           name="accessMode"
                           value="OPEN"
                           checked="${currentMode == AccessMode.OPEN}"
                           aria-labelledby="access-mode-open-label"
                           aria-describedby="access-mode-open-desc">
                </span>
            </label>

            <label for="access-mode-invite" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="access-mode-invite-label">${localizer.localize("admin.accessMode.inviteOnly.title")}</strong>
                        <span id="access-mode-invite-desc">${localizer.localize("admin.accessMode.inviteOnly.description")}</span>
                    </span>
                    <input id="access-mode-invite"
                           type="radio"
                           class="input"
                           name="accessMode"
                           value="INVITE_ONLY"
                           checked="${currentMode == AccessMode.INVITE_ONLY}"
                           aria-labelledby="access-mode-invite-label"
                           aria-describedby="access-mode-invite-desc">
                </span>
            </label>

            <label for="access-mode-waitlist" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="access-mode-waitlist-label">${localizer.localize("admin.accessMode.waitlist.title")}</strong>
                        <span id="access-mode-waitlist-desc">${localizer.localize("admin.accessMode.waitlist.description")}</span>
                    </span>
                    <input id="access-mode-waitlist"
                           type="radio"
                           class="input"
                           name="accessMode"
                           value="WAITLIST"
                           checked="${currentMode == AccessMode.WAITLIST}"
                           aria-labelledby="access-mode-waitlist-label"
                           aria-describedby="access-mode-waitlist-desc">
                </span>
            </label>
        </div>
    </fieldset>

    <div class="rounded-lg border border-border bg-muted/30 p-4 space-y-2">
        <label class="flex items-start justify-between gap-4 cursor-pointer">
            <span class="min-w-0">
                <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.accessMode.allowlist.label")}</span>
                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.accessMode.allowlist.help")}</span>
            </span>
            <input type="checkbox"
                   role="switch"
                   class="input shrink-0 mt-0.5"
                   name="allowlistEnabled"
                   value="true"
                   checked="${realm.allowlistEnabled()}">
        </label>
        <p class="text-xs text-muted-foreground">
            <span>${localizer.localize("admin.accessMode.allowlist.precedenceNote")}</span>
            <a href="/admin/realms/${realm.name()}/access-rules"
               class="ms-1 font-medium text-foreground underline underline-offset-4">
                ${localizer.localize("admin.accessRules.action.manage")}
            </a>
        </p>
    </div>

    <div class="space-y-3 border-t border-border pt-4">
        <label class="flex items-start gap-2.5 text-sm text-foreground">
            <input type="checkbox"
                   class="input shrink-0 mt-0.5"
                   name="emailVerificationRequired"
                   value="true"
                   checked="${realm.emailVerificationRequired()}">
            <span>
                <span class="block font-medium">${localizer.localize("admin.realms.field.emailVerificationRequired")}</span>
                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.realms.field.emailVerificationRequiredHelp")}</span>
            </span>
        </label>

        <label class="flex items-start gap-2.5 text-sm text-foreground">
            <input type="checkbox"
                   class="input shrink-0 mt-0.5"
                   name="passwordResetEnabled"
                   value="true"
                   checked="${realm.passwordResetEnabled()}">
            <span>
                <span class="block font-medium">${localizer.localize("admin.realms.field.passwordResetEnabled")}</span>
                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.realms.field.passwordResetEnabledHelp")}</span>
            </span>
        </label>
    </div>

    <div class="flex flex-wrap items-center justify-between gap-3 pt-2">
        <div class="flex items-center gap-3 text-xs text-muted-foreground">
            @if(currentMode == AccessMode.WAITLIST)
                <a href="/admin/realms/${realm.name()}/waitlist"
                   class="font-medium text-foreground underline underline-offset-4">
                    ${localizer.localize("admin.waitlist.action.openQueue")}
                </a>
            @endif
        </div>
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
