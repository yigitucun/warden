@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.application.OAuth2ClientService
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param AdminClientForm form
@param String errorMessage = null

<form id="create-client-form"
      method="post"
      action="/admin/realms/${realm.name()}/clients"
      hx-post="/admin/realms/${realm.name()}/clients"
      hx-target="#create-client-form"
      hx-swap="outerHTML"
      class="form space-y-4">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(errorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            <section>${errorMessage}</section>
        </div>
    @endif

    <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="client-id" class="label">${localizer.localize("admin.clients.field.clientId")}</label>
            <input id="client-id"
                   name="clientId"
                   type="text"
                   value="${form.clientId()}"
                   class="input h-9 w-full font-mono text-xs"
                   placeholder="${localizer.text("admin.clients.field.clientIdPlaceholder")}"
                   required
                   maxlength="128"
                   autocomplete="off"
                   autofocus>
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.clientIdHelp")}</p>
        </div>

        <div class="space-y-2">
            <label for="client-name" class="label">${localizer.localize("admin.clients.field.clientName")}</label>
            <input id="client-name"
                   name="clientName"
                   type="text"
                   value="${form.clientName()}"
                   class="input h-9 w-full"
                   placeholder="${localizer.text("admin.clients.field.clientNamePlaceholder")}"
                   required
                   maxlength="255"
                   autocomplete="off">
        </div>
    </div>

    <div class="border-t border-border pt-4 space-y-4">
        <div class="space-y-2">
            <label for="client-type" class="label">${localizer.localize("admin.clients.field.clientType")}</label>
            <select id="client-type"
                    name="clientType"
                    class="select w-full"
                    onchange="const pub = this.value === 'public'; document.getElementById('create-auth-methods').classList.toggle('hidden', pub); if (pub) { document.getElementById('create-require-pkce').checked = true; }">
                <option value="confidential" selected="${!form.publicClient()}">
                    ${localizer.localize("admin.clients.field.clientType.confidential")}
                </option>
                <option value="public" selected="${form.publicClient()}">
                    ${localizer.localize("admin.clients.field.clientType.public")}
                </option>
            </select>
        </div>

        <fieldset id="create-auth-methods" class="space-y-2 ${form.publicClient() ? "hidden" : ""}">
            <legend class="label">${localizer.localize("admin.clients.field.authMethods")}</legend>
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
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.authMethods.help")}</p>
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
                <label class="flex items-center gap-2 text-sm text-foreground">
                    <input type="checkbox"
                           name="grantTypes"
                           value="${OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS}"
                           checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS)}">
                    <span class="font-mono text-xs">${localizer.localize("admin.clients.field.grantType.clientCredentials")}</span>
                </label>
            </div>
        </fieldset>
    </div>

    <div class="border-t border-border pt-4 space-y-4">
        <div class="space-y-2">
            <label for="client-redirect-uris" class="label">${localizer.localize("admin.clients.field.redirectUris")}</label>
            <textarea id="client-redirect-uris"
                      name="redirectUris"
                      rows="3"
                      class="textarea w-full font-mono text-xs"
                      placeholder="${localizer.text("admin.clients.field.redirectUrisPlaceholder")}">${form.redirectUrisText()}</textarea>
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.redirectUrisHelp")}</p>
        </div>

        <div class="space-y-2">
            <label for="client-post-logout-uris" class="label">${localizer.localize("admin.clients.field.postLogoutRedirectUris")}</label>
            <textarea id="client-post-logout-uris"
                      name="postLogoutRedirectUris"
                      rows="2"
                      class="textarea w-full font-mono text-xs"
                      placeholder="${localizer.text("admin.clients.field.postLogoutRedirectUrisPlaceholder")}">${form.postLogoutRedirectUrisText()}</textarea>
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.postLogoutRedirectUrisHelp")}</p>
        </div>

        <div class="space-y-2">
            <label for="client-scopes" class="label">${localizer.localize("admin.clients.field.scopes")}</label>
            <input id="client-scopes"
                   name="scopes"
                   type="text"
                   value="${form.scopesText()}"
                   class="input h-9 w-full font-mono text-xs"
                   placeholder="${localizer.text("admin.clients.field.scopesPlaceholder")}"
                   autocomplete="off">
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.scopesHelp")}</p>
        </div>
    </div>

    <div class="border-t border-border pt-4 space-y-4">
        <fieldset class="space-y-2">
            <legend class="label">${localizer.localize("admin.clients.field.security")}</legend>
            <label class="flex items-start gap-2 text-sm text-foreground">
                <input id="create-require-pkce"
                       type="checkbox"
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
                <input id="create-require-consent"
                       type="checkbox"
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

        <div class="grid gap-4 sm:grid-cols-2">
            <div class="space-y-2">
                <label for="client-access-ttl" class="label">${localizer.localize("admin.clients.field.accessTokenTtl")}</label>
                <input id="client-access-ttl"
                       name="accessTokenTtlSeconds"
                       type="number"
                       min="1"
                       value="${form.accessTokenTtlSeconds()}"
                       class="input h-9 w-full tabular-nums"
                       required>
            </div>
            <div class="space-y-2">
                <label for="client-refresh-ttl" class="label">${localizer.localize("admin.clients.field.refreshTokenTtl")}</label>
                <input id="client-refresh-ttl"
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
        <a href="/admin/realms/${realm.name()}/clients" class="btn" data-variant="outline">${localizer.localize("common.cancel")}</a>
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.create")}</button>
    </div>
</form>
