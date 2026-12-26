@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.email.domain.EmailProviderType
@import com.yigitucun.warden.email.domain.RealmSmtpSettings
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmSmtpSettings settings
@param String smtpErrorMessage = null
@param String smtpStatusMessage = null

!{
    EmailProviderType provider = settings.providerType();
    boolean isHttpApi = provider.isHttpApi();
    boolean isSmtpOrSes = provider.isSmtp();
    boolean isSes = provider == EmailProviderType.AMAZON_SES;
    boolean isCustomSmtp = provider == EmailProviderType.SMTP;
    boolean isSendGrid = provider == EmailProviderType.SENDGRID;
    boolean isMailgun = provider == EmailProviderType.MAILGUN;
    String region = settings.providerRegion() != null ? settings.providerRegion() : "";
}

<form id="realm-smtp-form"
      method="post"
      action="/admin/realms/${realm.name()}/email"
      hx-post="/admin/realms/${realm.name()}/email"
      hx-target="#realm-smtp-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-6">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(smtpErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${smtpErrorMessage}</section>
        </div>
    @endif

    <label for="email-provider-enabled" class="flex">
        <span class="field" data-orientation="horizontal">
            <span class="min-w-0">
                <strong id="email-provider-enabled-label" class="flex flex-wrap items-center gap-2">
                    <span>${localizer.localize("admin.email.field.useCustomProvider")}</span>
                    @template.tag.statusBadge(
                        variant = settings.enabled() ? "success" : "neutral",
                        label = @`${settings.enabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`,
                        statusPillKey = "email-provider-status",
                        enabledLabel = localizer.text("common.enabled"),
                        disabledLabel = localizer.text("common.disabled")
                    )
                </strong>
                <span id="email-provider-enabled-description">${localizer.localize("admin.email.field.enabledHelp")}</span>
            </span>
            <input id="email-provider-enabled"
                   type="checkbox"
                   role="switch"
                   class="input"
                   name="enabled"
                   value="true"
                   checked="${settings.enabled()}"
                   data-master-toggle="email-provider-status"
                   aria-labelledby="email-provider-enabled-label"
                   aria-describedby="email-provider-enabled-description" />
        </span>
    </label>

    <fieldset class="fieldset">
        <legend data-variant="label">${localizer.localize("admin.email.provider.selectLabel")}</legend>
        <div role="radiogroup" class="grid gap-3 sm:grid-cols-2">
            <label for="email-provider-resend" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="email-provider-resend-label" class="flex flex-wrap items-center gap-2">
                            @template.tag.icon(name = "resend", className = "size-4 shrink-0 text-foreground")
                            <span>Resend</span>
                            <span class="badge font-mono text-[10px]" data-variant="secondary">HTTP API</span>
                        </strong>
                        <span id="email-provider-resend-description">${localizer.localize("admin.email.provider.resend.short")}</span>
                    </span>
                    <input type="radio" class="input" id="email-provider-resend" name="providerType" value="RESEND"
                           checked="${provider == EmailProviderType.RESEND}"
                           aria-labelledby="email-provider-resend-label" aria-describedby="email-provider-resend-description" />
                </span>
            </label>

            <label for="email-provider-sendgrid" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="email-provider-sendgrid-label" class="flex flex-wrap items-center gap-2">
                            @template.tag.icon(name = "sendgrid", className = "size-4 shrink-0")
                            <span>SendGrid</span>
                            <span class="badge font-mono text-[10px]" data-variant="secondary">HTTP API</span>
                        </strong>
                        <span id="email-provider-sendgrid-description">${localizer.localize("admin.email.provider.sendgrid.short")}</span>
                    </span>
                    <input type="radio" class="input" id="email-provider-sendgrid" name="providerType" value="SENDGRID"
                           checked="${provider == EmailProviderType.SENDGRID}"
                           aria-labelledby="email-provider-sendgrid-label" aria-describedby="email-provider-sendgrid-description" />
                </span>
            </label>

            <label for="email-provider-mailgun" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="email-provider-mailgun-label" class="flex flex-wrap items-center gap-2">
                            @template.tag.icon(name = "mailgun", className = "size-4 shrink-0")
                            <span>Mailgun</span>
                            <span class="badge font-mono text-[10px]" data-variant="secondary">HTTP API</span>
                        </strong>
                        <span id="email-provider-mailgun-description">${localizer.localize("admin.email.provider.mailgun.short")}</span>
                    </span>
                    <input type="radio" class="input" id="email-provider-mailgun" name="providerType" value="MAILGUN"
                           checked="${provider == EmailProviderType.MAILGUN}"
                           aria-labelledby="email-provider-mailgun-label" aria-describedby="email-provider-mailgun-description" />
                </span>
            </label>

            <label for="email-provider-ses" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="email-provider-ses-label" class="flex flex-wrap items-center gap-2">
                            @template.tag.icon(name = "amazon-ses", className = "size-4 shrink-0")
                            <span>Amazon SES</span>
                            <span class="badge font-mono text-[10px]" data-variant="secondary">SMTP</span>
                        </strong>
                        <span id="email-provider-ses-description">${localizer.localize("admin.email.provider.ses.short")}</span>
                    </span>
                    <input type="radio" class="input" id="email-provider-ses" name="providerType" value="AMAZON_SES"
                           checked="${provider == EmailProviderType.AMAZON_SES}"
                           aria-labelledby="email-provider-ses-label" aria-describedby="email-provider-ses-description" />
                </span>
            </label>

            <label for="email-provider-smtp" class="flex sm:col-span-2">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="email-provider-smtp-label" class="flex flex-wrap items-center gap-2">
                            @template.tag.icon(name = "server", className = "size-4 shrink-0 text-foreground")
                            <span>${localizer.localize("admin.email.provider.smtp.title")}</span>
                            <span class="badge font-mono text-[10px]" data-variant="secondary">SMTP</span>
                        </strong>
                        <span id="email-provider-smtp-description">${localizer.localize("admin.email.provider.smtp.short")}</span>
                    </span>
                    <input type="radio" class="input" id="email-provider-smtp" name="providerType" value="SMTP"
                           checked="${provider == EmailProviderType.SMTP}"
                           aria-labelledby="email-provider-smtp-label" aria-describedby="email-provider-smtp-description" />
                </span>
            </label>
        </div>
    </fieldset>

    <hr class="border-border">

    <div class="grid gap-6 lg:grid-cols-[minmax(0,220px)_1fr] lg:gap-8">
        <div class="space-y-2.5 min-w-0">
            <div class="space-y-1.5 ${provider == EmailProviderType.RESEND ? "" : "hidden"}" data-reveal-for-radio="providerType" data-reveal-value="RESEND">
                <div class="flex items-center gap-2">
                    <h3 class="text-sm font-semibold text-foreground">Resend</h3>
                    <span class="badge font-mono text-[10px]" data-variant="secondary">HTTP API</span>
                </div>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.email.provider.resend.hint")}</p>
            </div>
            <div class="space-y-1.5 ${provider == EmailProviderType.SENDGRID ? "" : "hidden"}" data-reveal-for-radio="providerType" data-reveal-value="SENDGRID">
                <div class="flex items-center gap-2">
                    <h3 class="text-sm font-semibold text-foreground">SendGrid</h3>
                    <span class="badge font-mono text-[10px]" data-variant="secondary">HTTP API</span>
                </div>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.email.provider.sendgrid.hint")}</p>
            </div>
            <div class="space-y-1.5 ${provider == EmailProviderType.MAILGUN ? "" : "hidden"}" data-reveal-for-radio="providerType" data-reveal-value="MAILGUN">
                <div class="flex items-center gap-2">
                    <h3 class="text-sm font-semibold text-foreground">Mailgun</h3>
                    <span class="badge font-mono text-[10px]" data-variant="secondary">HTTP API</span>
                </div>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.email.provider.mailgun.hint")}</p>
            </div>
            <div class="space-y-1.5 ${provider == EmailProviderType.AMAZON_SES ? "" : "hidden"}" data-reveal-for-radio="providerType" data-reveal-value="AMAZON_SES">
                <div class="flex items-center gap-2">
                    <h3 class="text-sm font-semibold text-foreground">Amazon SES</h3>
                    <span class="badge font-mono text-[10px]" data-variant="secondary">SMTP</span>
                </div>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.email.provider.ses.hint")}</p>
            </div>
            <div class="space-y-1.5 ${provider == EmailProviderType.SMTP ? "" : "hidden"}" data-reveal-for-radio="providerType" data-reveal-value="SMTP">
                <div class="flex items-center gap-2">
                    <h3 class="text-sm font-semibold text-foreground">${localizer.localize("admin.email.provider.smtp.title")}</h3>
                    <span class="badge font-mono text-[10px]" data-variant="secondary">SMTP</span>
                </div>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.email.provider.smtp.hint")}</p>
            </div>
            <p class="text-xs text-muted-foreground pt-1">${localizer.localize("admin.email.section.smtp.description")}</p>
        </div>

        <div class="space-y-4 min-w-0">
            <div class="grid gap-4 sm:grid-cols-2">
                <div class="space-y-2">
                    <label for="smtp-from-address" class="label">${localizer.localize("admin.email.field.fromAddress")}</label>
                    <input id="smtp-from-address"
                           name="fromAddress"
                           type="text"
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

            <%-- SendGrid Region --%>
            <div class="space-y-2 ${isSendGrid ? "" : "hidden"}"
                 data-reveal-for-radio="providerType"
                 data-reveal-value="SENDGRID"
                 data-disable-when-hidden="true">
                <label for="sendgrid-region" class="label">${localizer.localize("admin.email.field.region")}</label>
                <select id="sendgrid-region" name="providerRegion" class="select w-full" disabled="${!isSendGrid}">
                    <option value="global" selected="${!"eu".equalsIgnoreCase(region)}">Global (api.sendgrid.com)</option>
                    <option value="eu" selected="${"eu".equalsIgnoreCase(region)}">EU (api.eu.sendgrid.com)</option>
                </select>
            </div>

            <%-- Mailgun Region & Domain --%>
            <div class="grid gap-4 sm:grid-cols-2 ${isMailgun ? "" : "hidden"}"
                 data-reveal-for-radio="providerType"
                 data-reveal-value="MAILGUN"
                 data-disable-when-hidden="true">
                <div class="space-y-2">
                    <label for="mailgun-region" class="label">${localizer.localize("admin.email.field.region")}</label>
                    <select id="mailgun-region" name="providerRegion" class="select w-full" disabled="${!isMailgun}">
                        <option value="us" selected="${!"eu".equalsIgnoreCase(region)}">US (api.mailgun.net)</option>
                        <option value="eu" selected="${"eu".equalsIgnoreCase(region)}">EU (api.eu.mailgun.net)</option>
                    </select>
                </div>
                <div class="space-y-2">
                    <label for="mailgun-domain" class="label">${localizer.localize("admin.email.field.domain")}</label>
                    <input id="mailgun-domain"
                           name="providerDomain"
                           type="text"
                           value="${settings.providerDomain() != null ? settings.providerDomain() : ""}"
                           disabled="${!isMailgun}"
                           class="input w-full font-mono text-xs"
                           placeholder="mg.example.com"
                           autocomplete="off">
                </div>
            </div>

            <%-- Shared HTTP API Key field (Resend, SendGrid, Mailgun) --%>
            <div class="space-y-2 ${isHttpApi ? "" : "hidden"}"
                 data-reveal-any-radio="providerType"
                 data-reveal-value="RESEND,SENDGRID,MAILGUN"
                 data-disable-when-hidden="true">
                <div class="flex items-center justify-between gap-2">
                    <label for="provider-api-key" class="label">${localizer.localize("admin.email.field.apiKey")}</label>
                    @if(isHttpApi && settings.hasApiKey())
                        <span data-reveal-for-radio="providerType" data-reveal-value="${provider.name()}">
                            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("admin.email.field.apiKeyConfigured")}`)
                        </span>
                    @endif
                </div>
                <input id="provider-api-key"
                       name="apiKey"
                       type="password"
                       value=""
                       disabled="${!isHttpApi}"
                       class="input w-full font-mono text-xs"
                       placeholder="${isHttpApi && settings.hasApiKey() ? localizer.text("admin.email.field.apiKeyPlaceholderSaved") : localizer.text("admin.email.field.apiKeyPlaceholder")}"
                       autocomplete="new-password">
                @if(isHttpApi && settings.hasApiKey())
                    <label class="flex items-center gap-2 text-xs text-muted-foreground pt-0.5"
                           data-reveal-for-radio="providerType"
                           data-reveal-value="${provider.name()}"
                           data-disable-when-hidden="true">
                        <input type="checkbox" class="input shrink-0" name="clearApiKey" value="true" disabled="${!isHttpApi}">
                        <span>${localizer.localize("admin.email.field.clearApiKey")}</span>
                    </label>
                @endif
            </div>

            <%-- Amazon SES Region & Port --%>
            <div class="grid gap-4 sm:grid-cols-2 ${isSes ? "" : "hidden"}"
                 data-reveal-for-radio="providerType"
                 data-reveal-value="AMAZON_SES"
                 data-disable-when-hidden="true">
                <div class="space-y-2">
                    <label for="ses-region" class="label">${localizer.localize("admin.email.field.awsRegion")}</label>
                    <input id="ses-region"
                           name="providerRegion"
                           type="text"
                           value="${isSes ? region : ""}"
                           disabled="${!isSes}"
                           class="input w-full font-mono text-xs"
                           placeholder="eu-central-1"
                           autocomplete="off">
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.email.field.awsRegionHelp")}</p>
                </div>
                <div class="space-y-2">
                    <label for="ses-port" class="label">${localizer.localize("admin.email.field.port")}</label>
                    <select id="ses-port" name="port" class="select w-full tabular-nums" disabled="${!isSes}">
                        <option value="587" selected="${settings.port() != 465}">587 (STARTTLS)</option>
                        <option value="465" selected="${settings.port() == 465}">465 (SSL/TLS)</option>
                    </select>
                </div>
            </div>

            <%-- Custom SMTP Host & Port --%>
            <div class="grid gap-4 sm:grid-cols-3 ${isCustomSmtp ? "" : "hidden"}"
                 data-reveal-for-radio="providerType"
                 data-reveal-value="SMTP"
                 data-disable-when-hidden="true">
                <div class="space-y-2 sm:col-span-2">
                    <label for="smtp-host" class="label">${localizer.localize("admin.email.field.host")}</label>
                    <input id="smtp-host"
                           name="host"
                           type="text"
                           value="${settings.host() != null ? settings.host() : ""}"
                           disabled="${!isCustomSmtp}"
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
                           disabled="${!isCustomSmtp}"
                           class="input w-full tabular-nums"
                           aria-describedby="smtp-port-help">
                    <p id="smtp-port-help" class="text-xs text-muted-foreground">${localizer.localize("admin.email.field.portHelp")}</p>
                </div>
            </div>

            <%-- Shared SMTP Credentials (Amazon SES & Custom SMTP) --%>
            <div class="grid gap-4 sm:grid-cols-2 ${isSmtpOrSes ? "" : "hidden"}"
                 data-reveal-any-radio="providerType"
                 data-reveal-value="SMTP,AMAZON_SES"
                 data-disable-when-hidden="true">
                <div class="space-y-2">
                    <label for="smtp-username" class="label">${localizer.localize("admin.email.field.username")}</label>
                    <input id="smtp-username"
                           name="username"
                           type="text"
                           value="${settings.username() != null ? settings.username() : ""}"
                           disabled="${!isSmtpOrSes}"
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
                           disabled="${!isSmtpOrSes}"
                           class="input w-full"
                           placeholder="${isSmtpOrSes && settings.hasPassword() ? localizer.text("admin.email.field.passwordPlaceholderSaved") : localizer.text("admin.email.field.passwordPlaceholder")}"
                           aria-describedby="smtp-password-help"
                           autocomplete="new-password">
                    <p id="smtp-password-help" class="text-xs text-muted-foreground">
                        @if(isSmtpOrSes && settings.hasPassword())
                            ${localizer.localize("admin.email.field.passwordSaved")}
                        @else
                            ${localizer.localize("admin.email.field.passwordHelp")}
                        @endif
                    </p>
                </div>
            </div>

            <%-- Custom SMTP TLS toggles --%>
            <div class="border-t border-border pt-4 ${isCustomSmtp ? "" : "hidden"}"
                 data-reveal-for-radio="providerType"
                 data-reveal-value="SMTP"
                 data-disable-when-hidden="true">
                <fieldset class="space-y-2">
                    <legend class="label">${localizer.localize("admin.email.field.security")}</legend>
                    <div class="flex flex-wrap gap-6">
                        <label class="flex items-center gap-2 text-sm text-foreground">
                            <input id="smtp-starttls"
                                   type="checkbox"
                                   class="input shrink-0"
                                   name="starttlsEnabled"
                                   value="true"
                                   disabled="${!isCustomSmtp}"
                                   checked="${settings.starttlsEnabled()}">
                            <span>${localizer.localize("admin.email.field.starttls")}</span>
                        </label>
                        <label class="flex items-center gap-2 text-sm text-foreground">
                            <input id="smtp-ssl"
                                   type="checkbox"
                                   class="input shrink-0"
                                   name="sslEnabled"
                                   value="true"
                                   disabled="${!isCustomSmtp}"
                                   checked="${settings.sslEnabled()}">
                            <span>${localizer.localize("admin.email.field.ssl")}</span>
                        </label>
                    </div>
                </fieldset>
            </div>
        </div>
    </div>

    <div class="flex items-center justify-end gap-2 border-t border-border pt-4">
        <a href="#realm-test-email-section" class="btn" data-variant="outline">
            @template.tag.icon(name = "send", dataIcon = "inline-start")
            <span>${localizer.localize("admin.email.action.sendTest")}</span>
        </a>
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
