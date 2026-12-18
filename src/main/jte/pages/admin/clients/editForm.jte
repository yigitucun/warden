@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.application.OAuth2ClientService
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param AdminClientForm form
@param String editErrorMessage = null
@param String editStatusMessage = null

<form id="edit-client-form"
      method="post"
      action="/admin/realms/${realm.name()}/clients/${client.id().toString()}"
      hx-post="/admin/realms/${realm.name()}/clients/${client.id().toString()}"
      hx-target="#edit-client-form"
      hx-swap="outerHTML"
      class="form space-y-4">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(editErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            <section>${editErrorMessage}</section>
        </div>
    @endif

    @if(editStatusMessage != null)
        <div role="status" class="alert">
            <section>${editStatusMessage}</section>
        </div>
    @endif

    <div class="space-y-2">
        <label for="edit-client-name" class="label">${localizer.localize("admin.clients.field.clientName")}</label>
        <input id="edit-client-name"
               name="clientName"
               type="text"
               value="${form.clientName()}"
               class="input h-9 w-full max-w-md"
               placeholder="${localizer.text("admin.clients.field.clientNamePlaceholder")}"
               required
               maxlength="255"
               autocomplete="off">
    </div>

    <div class="grid gap-6 sm:grid-cols-2 pt-2">
        <fieldset class="space-y-2">
            <legend class="label">${localizer.localize("admin.clients.field.authMethods")}</legend>
            @if(client.isPublic())
                <input type="hidden" name="authenticationMethods" value="${OAuth2ClientService.AUTH_METHOD_NONE}">
                <div class="text-sm text-muted-foreground font-mono text-xs py-1">
                    ${localizer.localize("admin.clients.field.authMethod.none")}
                </div>
            @else
                <div class="flex flex-col gap-2">
                    <label class="flex items-center gap-2 text-sm text-foreground">
                        <input type="checkbox"
                               name="authenticationMethods"
                               value="${OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC}"
                               checked="${form.hasAuthMethod(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC)}">
                        <span class="font-mono text-xs">${localizer.localize("admin.clients.field.authMethod.basic")}</span>
                    </label>
                    <label class="flex items-center gap-2 text-sm text-foreground">
                        <input type="checkbox"
                               name="authenticationMethods"
                               value="${OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_POST}"
                               checked="${form.hasAuthMethod(OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_POST)}">
                        <span class="font-mono text-xs">${localizer.localize("admin.clients.field.authMethod.post")}</span>
                    </label>
                </div>
            @endif
        </fieldset>

        <fieldset class="space-y-2">
            <legend class="label">${localizer.localize("admin.clients.field.grantTypes")}</legend>
            <div class="flex flex-col gap-2">
                <label class="flex items-center gap-2 text-sm text-foreground">
                    <input type="checkbox"
                           name="grantTypes"
                           value="${OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE}"
                           checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE)}">
                    <span class="font-mono text-xs">${localizer.localize("admin.clients.field.grantType.authorizationCode")}</span>
                </label>
                <label class="flex items-center gap-2 text-sm text-foreground">
                    <input type="checkbox"
                           name="grantTypes"
                           value="${OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN}"
                           checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN)}">
                    <span class="font-mono text-xs">${localizer.localize("admin.clients.field.grantType.refreshToken")}</span>
                </label>
                @if(!client.isPublic())
                    <label class="flex items-center gap-2 text-sm text-foreground">
                        <input type="checkbox"
                               name="grantTypes"
                               value="${OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS}"
                               checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS)}">
                        <span class="font-mono text-xs">${localizer.localize("admin.clients.field.grantType.clientCredentials")}</span>
                    </label>
                @endif
            </div>
        </fieldset>
    </div>

    <div class="space-y-2">
        <label for="edit-redirect-uris" class="label">${localizer.localize("admin.clients.field.redirectUris")}</label>
        <textarea id="edit-redirect-uris"
                  name="redirectUris"
                  rows="3"
                  class="textarea w-full font-mono text-xs"
                  placeholder="${localizer.text("admin.clients.field.redirectUrisPlaceholder")}">${form.redirectUrisText()}</textarea>
        <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.redirectUrisHelp")}</p>
    </div>

    <div class="space-y-2">
        <label for="edit-post-logout-uris" class="label">${localizer.localize("admin.clients.field.postLogoutRedirectUris")}</label>
        <textarea id="edit-post-logout-uris"
                  name="postLogoutRedirectUris"
                  rows="2"
                  class="textarea w-full font-mono text-xs"
                  placeholder="${localizer.text("admin.clients.field.postLogoutRedirectUrisPlaceholder")}">${form.postLogoutRedirectUrisText()}</textarea>
        <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.postLogoutRedirectUrisHelp")}</p>
    </div>

    <div class="space-y-2">
        <label for="edit-scopes" class="label">${localizer.localize("admin.clients.field.scopes")}</label>
        <input id="edit-scopes"
               name="scopes"
               type="text"
               value="${form.scopesText()}"
               class="input h-9 w-full font-mono text-xs"
               placeholder="${localizer.text("admin.clients.field.scopesPlaceholder")}"
               autocomplete="off">
        <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.scopesHelp")}</p>
    </div>

    <div class="border-t border-border pt-4 space-y-4">
        <fieldset class="space-y-2">
            <legend class="label">${localizer.localize("admin.clients.field.security")}</legend>
            <label class="flex items-start gap-2 text-sm text-foreground">
                <input type="checkbox"
                       name="requirePkce"
                       value="true"
                       checked="${form.requirePkce()}"
                       class="mt-0.5">
                <span>
                    <span class="block font-medium">${localizer.localize("admin.clients.field.requirePkce")}</span>
                    <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.field.requirePkceHelp")}</span>
                </span>
            </label>
            <label class="flex items-start gap-2 text-sm text-foreground">
                <input type="checkbox"
                       name="requireConsent"
                       value="true"
                       checked="${form.requireConsent()}"
                       class="mt-0.5">
                <span>
                    <span class="block font-medium">${localizer.localize("admin.clients.field.requireConsent")}</span>
                    <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.field.requireConsentHelp")}</span>
                </span>
            </label>
        </fieldset>

        <div class="grid gap-4 sm:grid-cols-2 max-w-md">
            <div class="space-y-2">
                <label for="edit-access-ttl" class="label">${localizer.localize("admin.clients.field.accessTokenTtl")}</label>
                <input id="edit-access-ttl"
                       name="accessTokenTtlSeconds"
                       type="number"
                       min="1"
                       value="${form.accessTokenTtlSeconds()}"
                       class="input h-9 w-full tabular-nums"
                       required>
            </div>
            <div class="space-y-2">
                <label for="edit-refresh-ttl" class="label">${localizer.localize("admin.clients.field.refreshTokenTtl")}</label>
                <input id="edit-refresh-ttl"
                       name="refreshTokenTtlSeconds"
                       type="number"
                       min="1"
                       value="${form.refreshTokenTtlSeconds()}"
                       class="input h-9 w-full tabular-nums"
                       required>
            </div>
        </div>
    </div>

    <div class="flex items-center justify-end gap-2 pt-2">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
