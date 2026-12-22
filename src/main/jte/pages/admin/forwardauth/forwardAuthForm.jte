@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param boolean enabled = false
@param String allowedHostsText = ""
@param String forwardAuthErrorMessage = null
@param String forwardAuthStatusMessage = null

<form id="forward-auth-form"
      method="post"
      action="/admin/realms/${realm.name()}/forward-auth"
      hx-post="/admin/realms/${realm.name()}/forward-auth"
      hx-target="#forward-auth-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-5">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(forwardAuthErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${forwardAuthErrorMessage}</section>
        </div>
    @endif

    @if(forwardAuthStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${forwardAuthStatusMessage}</section>
        </div>
    @endif

    <label for="forward-auth-enabled" class="flex items-start justify-between gap-3 rounded-lg border bg-muted/30 p-3.5 cursor-pointer">
        <span class="space-y-0.5">
            <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.forwardAuth.field.enabled")}</span>
            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.forwardAuth.field.enabledHelp")}</span>
        </span>
        <input id="forward-auth-enabled"
               type="checkbox"
               role="switch"
               class="input shrink-0 mt-0.5"
               name="enabled"
               value="true"
               checked="${enabled}">
    </label>

    <div class="space-y-2">
        <label for="forward-auth-allowed-hosts" class="label">
            ${localizer.localize("admin.forwardAuth.field.allowedHosts")}
        </label>
        <textarea id="forward-auth-allowed-hosts"
                  name="allowedHosts"
                  rows="5"
                  class="textarea w-full font-mono text-xs"
                  aria-describedby="forward-auth-allowed-hosts-help"
                  placeholder="${localizer.text("admin.forwardAuth.field.allowedHostsPlaceholder")}">${allowedHostsText}</textarea>
        <p id="forward-auth-allowed-hosts-help" class="text-xs text-muted-foreground">
            ${localizer.localize("admin.forwardAuth.field.allowedHostsHelp")}
        </p>
    </div>

    <div class="flex items-center justify-end pt-1">
        <button type="submit" class="btn" data-variant="primary">
            ${localizer.localize("common.save")}
        </button>
    </div>
</form>
