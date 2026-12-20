@import com.yigitucun.warden.admin.web.AdminIdentityProviderForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProviderPreset
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param IdentityProviderPreset preset
@param AdminIdentityProviderForm form
@param String callbackUrl
@param String errorMessage = null

<form id="create-idp-form"
      method="post"
      action="/admin/realms/${realm.name()}/identity-providers"
      hx-post="/admin/realms/${realm.name()}/identity-providers"
      hx-target="#create-idp-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-5">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
    <input type="hidden" name="presetKey" value="${preset.key()}">
    <input type="hidden" name="providerType" value="${preset.providerType().name()}">

    @if(errorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${errorMessage}</section>
        </div>
    @endif

    <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="idp-alias" class="label">${localizer.localize("admin.idp.field.alias")}</label>
            <input id="idp-alias"
                   name="alias"
                   type="text"
                   value="${form.alias()}"
                   class="input w-full font-mono text-xs"
                   placeholder="${preset.key()}"
                   required="${preset.isGeneric()}"
                   autocomplete="off">
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.idp.field.aliasHelp")}</p>
        </div>

        <div class="space-y-2">
            <label for="idp-display-name" class="label">${localizer.localize("admin.idp.field.displayName")}</label>
            <input id="idp-display-name"
                   name="displayName"
                   type="text"
                   value="${form.displayName()}"
                   class="input w-full"
                   placeholder="${preset.defaultDisplayName()}"
                   autocomplete="off">
        </div>
    </div>

    <div class="space-y-2 border-y py-4">
        <label for="idp-callback-url" class="label">${localizer.localize("admin.idp.field.callbackUrl")}</label>
        <div class="flex items-center gap-1.5">
            <input id="idp-callback-url"
                   type="text"
                   readonly
                   value="${callbackUrl}"
                   class="input w-full font-mono text-xs bg-muted/40">
            <button type="button"
                    class="btn shrink-0"
                    data-variant="outline"
                    data-size="icon"
                    data-copy-value="${callbackUrl}"
                    data-copied-label="${localizer.text("common.copied")}"
                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.idp.field.callbackUrl")}"
                    title="${localizer.text("common.copy")}">
                @template.tag.icon(name = "copy")
            </button>
        </div>
        <p class="text-xs text-muted-foreground">${localizer.localize("admin.idp.field.callbackUrlsHelp")}</p>
    </div>

    <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="idp-client-id" class="label">${localizer.localize("admin.idp.field.clientId")}</label>
            <input id="idp-client-id"
                   name="clientId"
                   type="text"
                   value="${form.clientId()}"
                   class="input w-full font-mono text-xs"
                   placeholder="${localizer.text("admin.idp.field.clientIdPlaceholder")}"
                   required
                   autocomplete="off">
        </div>

        <div class="space-y-2">
            <label for="idp-client-secret" class="label">${localizer.localize("admin.idp.field.clientSecret")}</label>
            <input id="idp-client-secret"
                   name="clientSecret"
                   type="password"
                   value=""
                   class="input w-full"
                   placeholder="${localizer.text("admin.idp.field.clientSecretPlaceholder")}"
                   required
                   autocomplete="new-password">
        </div>
    </div>

    <div class="space-y-2">
        <label for="idp-scopes" class="label">${localizer.localize("admin.idp.field.scopes")}</label>
        <input id="idp-scopes"
               name="scopes"
               type="text"
               value="${form.scopes()}"
               class="input w-full font-mono text-xs"
               placeholder="${preset.defaultScopes()}"
               aria-describedby="idp-scopes-help"
               autocomplete="off">
        <p id="idp-scopes-help" class="text-xs text-muted-foreground">${localizer.localize("admin.idp.field.scopesHelp")}</p>
    </div>

    @if(preset.isGeneric())
        <div class="space-y-4 rounded-lg border bg-muted/20 p-4">
            <h3 class="text-sm font-semibold text-foreground">${localizer.localize("admin.idp.section.endpoints")}</h3>
            @if(preset.isOidc())
                <div class="space-y-2">
                    <label for="idp-issuer-uri" class="label">${localizer.localize("admin.idp.field.issuerUri")}</label>
                    <input id="idp-issuer-uri"
                           name="issuerUri"
                           type="url"
                           value="${form.issuerUri()}"
                           class="input w-full font-mono text-xs"
                           placeholder="https://idp.example.com"
                           autocomplete="off">
                </div>
            @endif
            <div class="space-y-2">
                <label for="idp-auth-uri" class="label">${localizer.localize("admin.idp.field.authorizationUri")}</label>
                <input id="idp-auth-uri"
                       name="authorizationUri"
                       type="url"
                       value="${form.authorizationUri()}"
                       class="input w-full font-mono text-xs"
                       placeholder="https://idp.example.com/oauth2/authorize"
                       required
                       autocomplete="off">
            </div>
            <div class="space-y-2">
                <label for="idp-token-uri" class="label">${localizer.localize("admin.idp.field.tokenUri")}</label>
                <input id="idp-token-uri"
                       name="tokenUri"
                       type="url"
                       value="${form.tokenUri()}"
                       class="input w-full font-mono text-xs"
                       placeholder="https://idp.example.com/oauth2/token"
                       required
                       autocomplete="off">
            </div>
            <div class="space-y-2">
                <label for="idp-userinfo-uri" class="label">${localizer.localize("admin.idp.field.userInfoUri")}</label>
                <input id="idp-userinfo-uri"
                       name="userInfoUri"
                       type="url"
                       value="${form.userInfoUri()}"
                       class="input w-full font-mono text-xs"
                       placeholder="https://idp.example.com/oauth2/userinfo"
                       required
                       autocomplete="off">
            </div>
            @if(preset.isOidc())
                <div class="space-y-2">
                    <label for="idp-jwks-uri" class="label">${localizer.localize("admin.idp.field.jwkSetUri")}</label>
                    <input id="idp-jwks-uri"
                           name="jwkSetUri"
                           type="url"
                           value="${form.jwkSetUri()}"
                           class="input w-full font-mono text-xs"
                           placeholder="https://idp.example.com/.well-known/jwks.json"
                           autocomplete="off">
                </div>
            @endif
            <div class="grid gap-4 sm:grid-cols-3 pt-2 border-t">
                <div class="space-y-2">
                    <label for="idp-user-id-attr" class="label">${localizer.localize("admin.idp.field.userIdAttribute")}</label>
                    <input id="idp-user-id-attr"
                           name="userIdAttribute"
                           type="text"
                           value="${form.userIdAttribute()}"
                           class="input w-full font-mono text-xs"
                           placeholder="${preset.userIdAttribute()}"
                           autocomplete="off">
                </div>
                <div class="space-y-2">
                    <label for="idp-email-attr" class="label">${localizer.localize("admin.idp.field.emailAttribute")}</label>
                    <input id="idp-email-attr"
                           name="emailAttribute"
                           type="text"
                           value="${form.emailAttribute()}"
                           class="input w-full font-mono text-xs"
                           placeholder="${preset.emailAttribute()}"
                           autocomplete="off">
                </div>
                <div class="space-y-2">
                    <label for="idp-name-attr" class="label">${localizer.localize("admin.idp.field.nameAttribute")}</label>
                    <input id="idp-name-attr"
                           name="nameAttribute"
                           type="text"
                           value="${form.nameAttribute()}"
                           class="input w-full font-mono text-xs"
                           placeholder="${preset.nameAttribute()}"
                           autocomplete="off">
                </div>
            </div>
        </div>
    @else
        <details class="rounded-lg border bg-muted/20 p-4">
            <summary class="cursor-pointer text-sm font-medium text-foreground select-none">
                ${localizer.localize("admin.idp.section.advanced")}
            </summary>
            <div class="mt-4 space-y-4">
                @if(preset.isOidc())
                    <div class="space-y-2">
                        <label for="idp-issuer-uri" class="label">${localizer.localize("admin.idp.field.issuerUri")}</label>
                        <input id="idp-issuer-uri" name="issuerUri" type="url" value="${form.issuerUri()}" class="input w-full font-mono text-xs" autocomplete="off">
                    </div>
                @endif
                <div class="space-y-2">
                    <label for="idp-auth-uri" class="label">${localizer.localize("admin.idp.field.authorizationUri")}</label>
                    <input id="idp-auth-uri" name="authorizationUri" type="url" value="${form.authorizationUri()}" class="input w-full font-mono text-xs" autocomplete="off">
                </div>
                <div class="space-y-2">
                    <label for="idp-token-uri" class="label">${localizer.localize("admin.idp.field.tokenUri")}</label>
                    <input id="idp-token-uri" name="tokenUri" type="url" value="${form.tokenUri()}" class="input w-full font-mono text-xs" autocomplete="off">
                </div>
                <div class="space-y-2">
                    <label for="idp-userinfo-uri" class="label">${localizer.localize("admin.idp.field.userInfoUri")}</label>
                    <input id="idp-userinfo-uri" name="userInfoUri" type="url" value="${form.userInfoUri()}" class="input w-full font-mono text-xs" autocomplete="off">
                </div>
                @if(preset.isOidc())
                    <div class="space-y-2">
                        <label for="idp-jwks-uri" class="label">${localizer.localize("admin.idp.field.jwkSetUri")}</label>
                        <input id="idp-jwks-uri" name="jwkSetUri" type="url" value="${form.jwkSetUri()}" class="input w-full font-mono text-xs" autocomplete="off">
                    </div>
                @endif
                <div class="grid gap-4 sm:grid-cols-3 pt-2 border-t">
                    <div class="space-y-2">
                        <label for="idp-user-id-attr" class="label">${localizer.localize("admin.idp.field.userIdAttribute")}</label>
                        <input id="idp-user-id-attr" name="userIdAttribute" type="text" value="${form.userIdAttribute()}" class="input w-full font-mono text-xs" autocomplete="off">
                    </div>
                    <div class="space-y-2">
                        <label for="idp-email-attr" class="label">${localizer.localize("admin.idp.field.emailAttribute")}</label>
                        <input id="idp-email-attr" name="emailAttribute" type="text" value="${form.emailAttribute()}" class="input w-full font-mono text-xs" autocomplete="off">
                    </div>
                    <div class="space-y-2">
                        <label for="idp-name-attr" class="label">${localizer.localize("admin.idp.field.nameAttribute")}</label>
                        <input id="idp-name-attr" name="nameAttribute" type="text" value="${form.nameAttribute()}" class="input w-full font-mono text-xs" autocomplete="off">
                    </div>
                </div>
            </div>
        </details>
    @endif

    <div class="space-y-3">
        <label class="flex items-start gap-2.5 text-sm text-foreground">
            <input type="checkbox"
                   class="input shrink-0 mt-0.5"
                   name="enabled"
                   value="true"
                   checked="${form.enabled()}">
            <span>
                <span class="block font-medium">${localizer.localize("admin.idp.field.enabled")}</span>
                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.idp.field.enabledHelp")}</span>
            </span>
        </label>

        <label class="flex items-start gap-2.5 text-sm text-foreground">
            <input type="checkbox"
                   class="input shrink-0 mt-0.5"
                   name="autoCreateUsers"
                   value="true"
                   checked="${form.autoCreateUsers()}">
            <span>
                <span class="block font-medium">${localizer.localize("admin.idp.field.autoCreateUsers")}</span>
                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.idp.field.autoCreateUsersHelp")}</span>
            </span>
        </label>
    </div>

    <div class="flex items-center justify-end gap-2 pt-2">
        <a href="/admin/realms/${realm.name()}/identity-providers" class="btn" data-variant="ghost">
            ${localizer.localize("common.cancel")}
        </a>
        <button type="submit" class="btn" data-variant="primary">
            ${localizer.localize("admin.idp.action.save")}
        </button>
    </div>
</form>
