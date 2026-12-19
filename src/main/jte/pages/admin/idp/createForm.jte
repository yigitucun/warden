@import java.util.List
@import com.yigitucun.warden.admin.web.AdminIdentityProviderForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProviderType
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<IdentityProviderType> availableTypes
@param AdminIdentityProviderForm form
@param String googleCallbackUrl
@param String githubCallbackUrl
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

    @if(errorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${errorMessage}</section>
        </div>
    @endif

    <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="idp-provider-type" class="label">${localizer.localize("admin.idp.field.providerType")}</label>
            <select id="idp-provider-type" name="providerType" class="select w-full">
                @for(IdentityProviderType type : availableTypes)
                    <option value="${type.name()}" selected="${type.name().equalsIgnoreCase(form.providerType())}">
                        ${type.defaultDisplayName()} (${type.alias()})
                    </option>
                @endfor
            </select>
        </div>

        <div class="space-y-2">
            <label for="idp-display-name" class="label">${localizer.localize("admin.idp.field.displayName")}</label>
            <input id="idp-display-name"
                   name="displayName"
                   type="text"
                   value="${form.displayName()}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.idp.field.displayNamePlaceholder")}"
                   autocomplete="off">
        </div>
    </div>

    <div class="space-y-3 border-y py-4">
        <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.idp.field.callbackUrlsHelp")}</p>
        @for(IdentityProviderType type : availableTypes)
            !{String cbUrl = type == IdentityProviderType.GOOGLE ? googleCallbackUrl : githubCallbackUrl;}
            <div class="space-y-1">
                <label for="idp-cb-${type.alias()}" class="text-xs font-medium text-foreground">
                    ${localizer.text("admin.idp.field.callbackUrlFor", type.defaultDisplayName())}
                </label>
                <div class="flex items-center gap-1.5">
                    <input id="idp-cb-${type.alias()}"
                           type="text"
                           readonly
                           value="${cbUrl}"
                           class="input w-full font-mono text-xs bg-muted/40">
                    <button type="button"
                            class="btn shrink-0"
                            data-variant="outline"
                            data-size="icon"
                            data-copy-value="${cbUrl}"
                            data-copied-label="${localizer.text("common.copied")}"
                            aria-label="${localizer.text("common.copy")} ${localizer.text("admin.idp.field.callbackUrl")}"
                            title="${localizer.text("common.copy")}">
                        @template.tag.icon(name = "copy")
                    </button>
                </div>
            </div>
        @endfor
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
               placeholder="${localizer.text("admin.idp.field.scopesPlaceholder")}"
               aria-describedby="idp-scopes-help"
               autocomplete="off">
        <p id="idp-scopes-help" class="text-xs text-muted-foreground">${localizer.localize("admin.idp.field.scopesHelp")}</p>
    </div>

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
