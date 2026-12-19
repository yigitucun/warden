@import com.yigitucun.warden.credential.application.CredentialService
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param Realm realm
@param String realmName
@param String csrfParameterName
@param String csrfToken
@param String passwordErrorMessage = null
@param String passwordStatusMessage = null

<form id="account-password-form"
      method="post"
      action="/realms/${realmName}/account/password"
      hx-post="/realms/${realmName}/account/password"
      hx-target="#account-password-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      hx-disabled-elt="find button[type='submit']"
      class="space-y-4">
    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

    @if(passwordErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${passwordErrorMessage}</section>
        </div>
    @endif

    @if(passwordStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${passwordStatusMessage}</section>
        </div>
    @endif

    <div class="max-w-md space-y-4">
        <div class="space-y-2">
            <label for="account-current-password" class="label">${localizer.localize("account.security.field.currentPassword")}</label>
            <input id="account-current-password"
                   name="currentPassword"
                   type="password"
                   value=""
                   class="input w-full"
                   placeholder="${localizer.text("account.security.field.currentPasswordPlaceholder")}"
                   required
                   autocomplete="current-password">
        </div>

        <div class="space-y-2">
            <label for="account-new-password" class="label">${localizer.localize("admin.users.field.newPassword")}</label>
            <input id="account-new-password"
                   name="newPassword"
                   type="password"
                   value=""
                   class="input w-full"
                   placeholder="${localizer.text("admin.users.field.passwordPlaceholder")}"
                   aria-describedby="account-new-password-help"
                   required
                   minlength="${realm.passwordMinLength()}"
                   maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                   autocomplete="new-password">
            <p id="account-new-password-help" class="text-xs text-muted-foreground">
                ${localizer.localize("admin.users.field.newPasswordHelp", realm.passwordMinLength(), CredentialService.MAX_PASSWORD_LENGTH)}
            </p>
        </div>

        <div class="space-y-2">
            <label for="account-confirm-password" class="label">${localizer.localize("admin.users.field.confirmPassword")}</label>
            <input id="account-confirm-password"
                   name="confirmPassword"
                   type="password"
                   value=""
                   class="input w-full"
                   placeholder="${localizer.text("admin.users.field.confirmPasswordPlaceholder")}"
                   required
                   minlength="${realm.passwordMinLength()}"
                   maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                   autocomplete="new-password">
        </div>
    </div>

    <div class="flex items-center justify-end pt-2">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("account.security.action.changePassword")}</button>
    </div>
</form>
