@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param AdminClientForm form
@param String urlsErrorMessage = null

!{String baseUrl = "/admin/realms/" + realm.name() + "/clients/" + client.id().toString();}

<section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.urls.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.urls.description")}</p>
    </div>

    <form method="post" action="${baseUrl}/urls" class="space-y-5">
        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

        @if(urlsErrorMessage != null)
            <div role="alert" class="alert" data-variant="destructive">
                @template.tag.icon(name = "alert-circle")
                <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                <section>${urlsErrorMessage}</section>
            </div>
        @endif

        <div class="space-y-2">
            <label for="urls-redirect-uris" class="label">${localizer.localize("admin.clients.field.redirectUris")}</label>
            <textarea id="urls-redirect-uris"
                      name="redirectUris"
                      rows="4"
                      class="textarea w-full font-mono text-xs"
                      aria-describedby="urls-redirect-uris-help"
                      placeholder="${localizer.text("admin.clients.field.redirectUrisPlaceholder")}">${form.redirectUrisText()}</textarea>
            <p id="urls-redirect-uris-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.urls.redirectUrisHelp")}</p>
        </div>

        <div class="space-y-2">
            <label for="urls-post-logout-uris" class="label">${localizer.localize("admin.clients.field.postLogoutRedirectUris")}</label>
            <textarea id="urls-post-logout-uris"
                      name="postLogoutRedirectUris"
                      rows="3"
                      class="textarea w-full font-mono text-xs"
                      aria-describedby="urls-post-logout-uris-help"
                      placeholder="${localizer.text("admin.clients.field.postLogoutRedirectUrisPlaceholder")}">${form.postLogoutRedirectUrisText()}</textarea>
            <p id="urls-post-logout-uris-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.postLogoutRedirectUrisHelp")}</p>
        </div>

        <div class="border-t pt-4 space-y-2">
            <label for="urls-allowed-web-origins" class="label">${localizer.localize("admin.clients.field.allowedWebOrigins")}</label>
            <textarea id="urls-allowed-web-origins"
                      name="allowedWebOrigins"
                      rows="3"
                      class="textarea w-full font-mono text-xs"
                      aria-describedby="urls-allowed-web-origins-help"
                      placeholder="${localizer.text("admin.clients.field.allowedWebOriginsPlaceholder")}">${form.allowedWebOriginsText()}</textarea>
            <p id="urls-allowed-web-origins-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.allowedWebOriginsHelp")}</p>
        </div>

        <div class="border-t pt-4">
            <div class="max-w-xl space-y-2">
                <label for="urls-login-uri" class="label">${localizer.localize("admin.clients.field.applicationLoginUri")}</label>
                <input id="urls-login-uri"
                       name="applicationLoginUri"
                       type="url"
                       value="${form.applicationLoginUri()}"
                       class="input w-full font-mono text-xs"
                       aria-describedby="urls-login-uri-help"
                       placeholder="https://app.example.com/login"
                       autocomplete="off">
                <p id="urls-login-uri-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.applicationLoginUriHelp")}</p>
            </div>
        </div>

        <div class="flex items-center justify-end pt-2">
            <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
        </div>
    </form>
</section>
