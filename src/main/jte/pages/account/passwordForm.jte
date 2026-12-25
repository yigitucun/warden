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
@param String passwordWarningMessage = null

!{
    String showPasswordLabel = localizer.text("account.password.toggle.show");
    String hidePasswordLabel = localizer.text("account.password.toggle.hide");
}

<form id="account-password-form"
      method="post"
      action="/realms/${realmName}/account/password"
      hx-post="/realms/${realmName}/account/password"
      hx-target="#account-password-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      hx-disabled-elt="find button[type='submit']"
      class="space-y-5">
    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

    @if(passwordErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${passwordErrorMessage}</section>
        </div>
    @endif
    @if(passwordWarningMessage != null)
        <div role="alert" class="alert">
            @template.tag.icon(name = "alert-triangle")
            <h2>${localizer.localize("attackProtection.hibp.warningTitle")}</h2>
            <section>${passwordWarningMessage}</section>
        </div>
    @endif


    <div class="space-y-4">
        <div class="space-y-2">
            <label for="account-current-password" class="label">${localizer.localize("account.security.field.currentPassword")}</label>
            <div class="relative">
                <input id="account-current-password"
                       name="currentPassword"
                       type="password"
                       value=""
                       class="input w-full pr-10"
                       placeholder="${localizer.text("account.security.field.currentPasswordPlaceholder")}"
                       required
                       autocomplete="current-password">
                <button type="button"
                        class="group absolute inset-y-0 right-1.5 my-auto inline-flex size-7 items-center justify-center rounded-md text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        data-password-toggle="account-current-password"
                        data-show-label="${showPasswordLabel}"
                        data-hide-label="${hidePasswordLabel}"
                        data-visible="false"
                        aria-pressed="false"
                        aria-label="${showPasswordLabel}"
                        title="${showPasswordLabel}">
                    <span class="inline-flex group-data-[visible=true]:hidden">
                        @template.tag.icon(name = "eye")
                    </span>
                    <span class="hidden group-data-[visible=true]:inline-flex">
                        @template.tag.icon(name = "eye-off")
                    </span>
                </button>
            </div>
        </div>

        <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div class="space-y-2">
                <label for="account-new-password" class="label">${localizer.localize("admin.users.field.newPassword")}</label>
                <div class="relative">
                    <input id="account-new-password"
                           name="newPassword"
                           type="password"
                           value=""
                           class="input w-full pr-10"
                           placeholder="${localizer.text("admin.users.field.passwordPlaceholder")}"
                           aria-describedby="account-new-password-help"
                           required
                           minlength="${realm.passwordMinLength()}"
                           maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                           autocomplete="new-password">
                    <button type="button"
                            class="group absolute inset-y-0 right-1.5 my-auto inline-flex size-7 items-center justify-center rounded-md text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            data-password-toggle="account-new-password"
                            data-show-label="${showPasswordLabel}"
                            data-hide-label="${hidePasswordLabel}"
                            data-visible="false"
                            aria-pressed="false"
                            aria-label="${showPasswordLabel}"
                            title="${showPasswordLabel}">
                        <span class="inline-flex group-data-[visible=true]:hidden">
                            @template.tag.icon(name = "eye")
                        </span>
                        <span class="hidden group-data-[visible=true]:inline-flex">
                            @template.tag.icon(name = "eye-off")
                        </span>
                    </button>
                </div>
                <p id="account-new-password-help" class="text-xs text-muted-foreground">
                    ${localizer.localize("admin.users.field.newPasswordHelp", realm.passwordMinLength(), CredentialService.MAX_PASSWORD_LENGTH)}
                </p>
            </div>

            <div class="space-y-2">
                <label for="account-confirm-password" class="label">${localizer.localize("admin.users.field.confirmPassword")}</label>
                <div class="relative">
                    <input id="account-confirm-password"
                           name="confirmPassword"
                           type="password"
                           value=""
                           class="input w-full pr-10"
                           placeholder="${localizer.text("admin.users.field.confirmPasswordPlaceholder")}"
                           required
                           minlength="${realm.passwordMinLength()}"
                           maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                           autocomplete="new-password">
                    <button type="button"
                            class="group absolute inset-y-0 right-1.5 my-auto inline-flex size-7 items-center justify-center rounded-md text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            data-password-toggle="account-confirm-password"
                            data-show-label="${showPasswordLabel}"
                            data-hide-label="${hidePasswordLabel}"
                            data-visible="false"
                            aria-pressed="false"
                            aria-label="${showPasswordLabel}"
                            title="${showPasswordLabel}">
                        <span class="inline-flex group-data-[visible=true]:hidden">
                            @template.tag.icon(name = "eye")
                        </span>
                        <span class="hidden group-data-[visible=true]:inline-flex">
                            @template.tag.icon(name = "eye-off")
                        </span>
                    </button>
                </div>
            </div>
        </div>
    </div>

    <div class="border-t pt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <p class="flex items-center gap-2 text-xs text-muted-foreground">
            @template.tag.icon(name = "info", className = "size-4 shrink-0")
            <span>${localizer.localize("account.password.sessionNotice")}</span>
        </p>
        <button type="submit" class="btn shrink-0 self-end sm:self-auto" data-variant="primary">
            ${localizer.localize("account.security.action.changePassword")}
        </button>
    </div>
</form>
