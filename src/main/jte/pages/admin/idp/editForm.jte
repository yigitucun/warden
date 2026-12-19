@import com.yigitucun.warden.admin.web.AdminIdentityProviderForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param IdentityProvider provider
@param AdminIdentityProviderForm form
@param String editErrorMessage = null
@param String editStatusMessage = null

<form id="edit-idp-form"
      method="post"
      action="/admin/realms/${realm.name()}/identity-providers/${provider.id().toString()}"
      hx-post="/admin/realms/${realm.name()}/identity-providers/${provider.id().toString()}"
      hx-target="#edit-idp-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-5">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(editErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${editErrorMessage}</section>
        </div>
    @endif

    @if(editStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${editStatusMessage}</section>
        </div>
    @endif

    <div class="space-y-2">
        <label for="edit-idp-display-name" class="label">${localizer.localize("admin.idp.field.displayName")}</label>
        <input id="edit-idp-display-name"
               name="displayName"
               type="text"
               value="${form.displayName()}"
               class="input w-full"
               placeholder="${localizer.text("admin.idp.field.displayNamePlaceholder")}"
               autocomplete="off">
    </div>

    <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="edit-idp-client-id" class="label">${localizer.localize("admin.idp.field.clientId")}</label>
            <input id="edit-idp-client-id"
                   name="clientId"
                   type="text"
                   value="${form.clientId()}"
                   class="input w-full font-mono text-xs"
                   placeholder="${localizer.text("admin.idp.field.clientIdPlaceholder")}"
                   required
                   autocomplete="off">
        </div>

        <div class="space-y-2">
            <label for="edit-idp-client-secret" class="label">${localizer.localize("admin.idp.field.clientSecret")}</label>
            <input id="edit-idp-client-secret"
                   name="clientSecret"
                   type="password"
                   value=""
                   class="input w-full"
                   placeholder="${provider.hasClientSecret() ? localizer.text("admin.idp.field.clientSecretPlaceholderSaved") : localizer.text("admin.idp.field.clientSecretPlaceholder")}"
                   aria-describedby="edit-idp-client-secret-help"
                   autocomplete="new-password">
            <p id="edit-idp-client-secret-help" class="text-xs text-muted-foreground">
                ${localizer.localize("admin.idp.field.clientSecretSavedHelp")}
            </p>
        </div>
    </div>

    <div class="space-y-2">
        <label for="edit-idp-scopes" class="label">${localizer.localize("admin.idp.field.scopes")}</label>
        <input id="edit-idp-scopes"
               name="scopes"
               type="text"
               value="${form.scopes()}"
               class="input w-full font-mono text-xs"
               placeholder="${localizer.text("admin.idp.field.scopesPlaceholder")}"
               aria-describedby="edit-idp-scopes-help"
               autocomplete="off">
        <p id="edit-idp-scopes-help" class="text-xs text-muted-foreground">${localizer.localize("admin.idp.field.scopesHelp")}</p>
    </div>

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

    <div class="flex items-center justify-end pt-2">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
