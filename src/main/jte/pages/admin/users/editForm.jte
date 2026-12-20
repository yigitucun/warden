@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param String email = ""
@param String firstName = ""
@param String lastName = ""
@param String editErrorMessage = null
@param String editStatusMessage = null

<form id="edit-user-form"
      method="post"
      action="/admin/realms/${realm.name()}/users/${user.id().toString()}"
      hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}"
      hx-target="#edit-user-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-4">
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

    <div class="grid gap-4 grid-cols-1 md:grid-cols-2">
        <div class="space-y-2 md:col-span-2">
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

    <div class="flex items-center justify-end pt-2">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
