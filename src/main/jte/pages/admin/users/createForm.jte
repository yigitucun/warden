@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.credential.application.CredentialService
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String username = ""
@param String email = ""
@param String firstName = ""
@param String lastName = ""
@param String errorMessage = null

<form id="create-user-form"
      method="post"
      action="/admin/realms/${realm.name()}/users"
      hx-post="/admin/realms/${realm.name()}/users"
      hx-target="#create-user-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-4">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(errorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${errorMessage}</section>
        </div>
    @endif

    <div class="space-y-2">
        <label for="user-username" class="label">${localizer.localize("admin.users.field.username")}</label>
        <input id="user-username"
               name="username"
               type="text"
               value="${username}"
               class="input w-full font-mono text-xs"
               placeholder="${localizer.text("admin.users.field.usernamePlaceholder")}"
               aria-describedby="user-username-help"
               required
               maxlength="64"
               autocomplete="off"
               autofocus>
        <p id="user-username-help" class="text-xs text-muted-foreground">${localizer.localize("admin.users.field.usernameHelp")}</p>
    </div>

    <div class="space-y-2">
        <label for="user-email" class="label">${localizer.localize("admin.users.field.email")}</label>
        <input id="user-email"
               name="email"
               type="email"
               value="${email}"
               class="input w-full"
               placeholder="${localizer.text("admin.users.field.emailPlaceholder")}"
               maxlength="254"
               autocomplete="off">
    </div>

    <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="user-first-name" class="label">${localizer.localize("admin.users.field.firstName")}</label>
            <input id="user-first-name"
                   name="firstName"
                   type="text"
                   value="${firstName}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.users.field.firstNamePlaceholder")}"
                   autocomplete="off">
        </div>
        <div class="space-y-2">
            <label for="user-last-name" class="label">${localizer.localize("admin.users.field.lastName")}</label>
            <input id="user-last-name"
                   name="lastName"
                   type="text"
                   value="${lastName}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.users.field.lastNamePlaceholder")}"
                   autocomplete="off">
        </div>
    </div>

    <div class="border-t pt-4 space-y-4">
        <div class="space-y-2">
            <label for="user-password" class="label">${localizer.localize("admin.users.field.initialPassword")}</label>
            <input id="user-password"
                   name="password"
                   type="password"
                   value=""
                   class="input w-full"
                   placeholder="${localizer.text("admin.users.field.passwordPlaceholder")}"
                   aria-describedby="user-password-help"
                   maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                   autocomplete="new-password">
            <p id="user-password-help" class="text-xs text-muted-foreground">
                ${localizer.localize("admin.users.field.initialPasswordHelp", realm.passwordMinLength(), CredentialService.MAX_PASSWORD_LENGTH)}
            </p>
        </div>

        <div class="space-y-2">
            <label for="user-confirm-password" class="label">${localizer.localize("admin.users.field.confirmPassword")}</label>
            <input id="user-confirm-password"
                   name="confirmPassword"
                   type="password"
                   value=""
                   class="input w-full"
                   placeholder="${localizer.text("admin.users.field.confirmPasswordPlaceholder")}"
                   maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                   autocomplete="new-password">
        </div>
    </div>

    <div class="flex items-center justify-end gap-2 pt-2">
        <a href="/admin/realms/${realm.name()}/users" class="btn" data-variant="outline">${localizer.localize("common.cancel")}</a>
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.create")}</button>
    </div>
</form>
