@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.email.domain.RealmSmtpSettings
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmSmtpSettings settings
@param String smtpErrorMessage = null
@param String smtpStatusMessage = null

<form id="realm-smtp-form"
      method="post"
      action="/admin/realms/${realm.name()}/email"
      hx-post="/admin/realms/${realm.name()}/email"
      hx-target="#realm-smtp-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-5">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(smtpErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${smtpErrorMessage}</section>
        </div>
    @endif


    <label class="flex items-start gap-2.5 text-sm text-foreground">
        <input type="checkbox"
               class="input shrink-0 mt-0.5"
               name="enabled"
               value="true"
               checked="${settings.enabled()}">
        <span>
            <span class="block font-medium">${localizer.localize("admin.email.field.enabled")}</span>
            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.email.field.enabledHelp")}</span>
        </span>
    </label>

    <div class="space-y-2 border-b pb-4">
        <span class="label">${localizer.localize("admin.email.presets.label")}</span>
        <div class="flex flex-wrap gap-2" role="group" aria-label="${localizer.text("admin.email.presets.label")}">
            <button type="button"
                    class="btn"
                    data-variant="outline"
                    data-size="xs"
                    data-smtp-preset="resend"
                    data-smtp-host="smtp.resend.com"
                    data-smtp-port="587"
                    data-smtp-username="resend"
                    data-smtp-starttls="true"
                    data-smtp-ssl="false">Resend</button>
            <button type="button"
                    class="btn"
                    data-variant="outline"
                    data-size="xs"
                    data-smtp-preset="ses"
                    data-smtp-host="email-smtp.eu-central-1.amazonaws.com"
                    data-smtp-port="587"
                    data-smtp-username=""
                    data-smtp-starttls="true"
                    data-smtp-ssl="false">Amazon SES</button>
            <button type="button"
                    class="btn"
                    data-variant="outline"
                    data-size="xs"
                    data-smtp-preset="sendgrid"
                    data-smtp-host="smtp.sendgrid.net"
                    data-smtp-port="587"
                    data-smtp-username="apikey"
                    data-smtp-starttls="true"
                    data-smtp-ssl="false">SendGrid</button>
            <button type="button"
                    class="btn"
                    data-variant="outline"
                    data-size="xs"
                    data-smtp-preset="mailgun"
                    data-smtp-host="smtp.mailgun.org"
                    data-smtp-port="587"
                    data-smtp-username=""
                    data-smtp-starttls="true"
                    data-smtp-ssl="false">Mailgun</button>
            <button type="button"
                    class="btn"
                    data-variant="outline"
                    data-size="xs"
                    data-smtp-preset="custom"
                    data-smtp-host=""
                    data-smtp-port="587"
                    data-smtp-username=""
                    data-smtp-starttls="true"
                    data-smtp-ssl="false">${localizer.localize("admin.email.presets.custom")}</button>
        </div>
        <p class="text-xs text-muted-foreground">${localizer.localize("admin.email.presets.help")}</p>
    </div>

    <div class="grid gap-4 sm:grid-cols-3">
        <div class="space-y-2 sm:col-span-2">
            <label for="smtp-host" class="label">${localizer.localize("admin.email.field.host")}</label>
            <input id="smtp-host"
                   name="host"
                   type="text"
                   value="${settings.host() != null ? settings.host() : ""}"
                   class="input w-full font-mono text-xs"
                   placeholder="${localizer.text("admin.email.field.hostPlaceholder")}"
                   autocomplete="off">
        </div>
        <div class="space-y-2">
            <label for="smtp-port" class="label">${localizer.localize("admin.email.field.port")}</label>
            <input id="smtp-port"
                   name="port"
                   type="number"
                   min="${RealmSmtpSettings.MIN_PORT}"
                   max="${RealmSmtpSettings.MAX_PORT}"
                   value="${settings.port()}"
                   class="input w-full tabular-nums"
                   aria-describedby="smtp-port-help"
                   required>
            <p id="smtp-port-help" class="text-xs text-muted-foreground">${localizer.localize("admin.email.field.portHelp")}</p>
        </div>
    </div>

    <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="smtp-username" class="label">${localizer.localize("admin.email.field.username")}</label>
            <input id="smtp-username"
                   name="username"
                   type="text"
                   value="${settings.username() != null ? settings.username() : ""}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.email.field.usernamePlaceholder")}"
                   autocomplete="off">
        </div>
        <div class="space-y-2">
            <label for="smtp-password" class="label">${localizer.localize("admin.email.field.password")}</label>
            <input id="smtp-password"
                   name="password"
                   type="password"
                   value=""
                   class="input w-full"
                   placeholder="${settings.hasPassword() ? localizer.text("admin.email.field.passwordPlaceholderSaved") : localizer.text("admin.email.field.passwordPlaceholder")}"
                   aria-describedby="smtp-password-help"
                   autocomplete="new-password">
            <p id="smtp-password-help" class="text-xs text-muted-foreground">
                @if(settings.hasPassword())
                    ${localizer.localize("admin.email.field.passwordSaved")}
                @else
                    ${localizer.localize("admin.email.field.passwordHelp")}
                @endif
            </p>
        </div>
    </div>

    <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="smtp-from-address" class="label">${localizer.localize("admin.email.field.fromAddress")}</label>
            <input id="smtp-from-address"
                   name="fromAddress"
                   type="email"
                   value="${settings.fromAddress() != null ? settings.fromAddress() : ""}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.email.field.fromAddressPlaceholder")}"
                   autocomplete="off">
        </div>
        <div class="space-y-2">
            <label for="smtp-from-name" class="label">${localizer.localize("admin.email.field.fromName")}</label>
            <input id="smtp-from-name"
                   name="fromName"
                   type="text"
                   value="${settings.fromName() != null ? settings.fromName() : ""}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.email.field.fromNamePlaceholder")}"
                   autocomplete="off">
        </div>
    </div>

    <div class="border-t pt-4">
        <fieldset class="space-y-2">
            <legend class="label">${localizer.localize("admin.email.field.security")}</legend>
            <div class="flex flex-wrap gap-6">
                <label class="flex items-center gap-2 text-sm text-foreground">
                    <input id="smtp-starttls"
                           type="checkbox"
                           class="input shrink-0"
                           name="starttlsEnabled"
                           value="true"
                           checked="${settings.starttlsEnabled()}">
                    <span>${localizer.localize("admin.email.field.starttls")}</span>
                </label>
                <label class="flex items-center gap-2 text-sm text-foreground">
                    <input id="smtp-ssl"
                           type="checkbox"
                           class="input shrink-0"
                           name="sslEnabled"
                           value="true"
                           checked="${settings.sslEnabled()}">
                    <span>${localizer.localize("admin.email.field.ssl")}</span>
                </label>
            </div>
        </fieldset>
    </div>

    <div class="flex items-center justify-end pt-2">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
