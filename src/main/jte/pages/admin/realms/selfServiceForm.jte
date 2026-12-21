@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String selfServiceStatusMessage = null

<form id="realm-self-service-form"
      method="post"
      action="/admin/realms/${realm.name()}/self-service"
      hx-post="/admin/realms/${realm.name()}/self-service"
      hx-target="#realm-self-service-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-4">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(selfServiceStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${selfServiceStatusMessage}</section>
        </div>
    @endif

    <div class="space-y-3">
        <label class="flex items-start gap-2.5 text-sm text-foreground">
            <input type="checkbox"
                   class="input shrink-0 mt-0.5"
                   name="registrationEnabled"
                   value="true"
                   checked="${realm.registrationEnabled()}">
            <span>
                <span class="block font-medium">${localizer.localize("admin.realms.field.registrationEnabled")}</span>
                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.realms.field.registrationEnabledHelp")}</span>
            </span>
        </label>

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

    <div class="flex items-center justify-end pt-2">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
