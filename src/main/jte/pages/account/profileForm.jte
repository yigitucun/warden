@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param User user
@param String csrfParameterName
@param String csrfToken
@param String email = ""
@param String firstName = ""
@param String lastName = ""
@param String profileErrorMessage = null
@param String profileStatusMessage = null

<form id="account-profile-form"
      method="post"
      action="/realms/${realmName}/account/profile"
      hx-post="/realms/${realmName}/account/profile"
      hx-target="#account-profile-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-5">
    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

    @if(profileErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${profileErrorMessage}</section>
        </div>
    @endif

    @if(profileStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${profileStatusMessage}</section>
        </div>
    @endif

    <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="account-username" class="label">${localizer.localize("admin.users.field.username")}</label>
            <input id="account-username"
                   type="text"
                   value="${user.username()}"
                   class="input w-full font-mono text-xs bg-muted"
                   disabled
                   readonly>
        </div>

        <div class="space-y-2">
            <div class="flex items-center justify-between gap-2">
                <label for="account-email" class="label">${localizer.localize("admin.users.field.email")}</label>
                @if(user.email() != null && !user.email().isBlank())
                    @if(user.emailVerified())
                        <span class="badge" data-variant="outline">${localizer.localize("account.profile.badge.verified")}</span>
                    @else
                        <span class="badge" data-variant="secondary">${localizer.localize("account.profile.badge.unverified")}</span>
                    @endif
                @endif
            </div>
            <input id="account-email"
                   name="email"
                   type="email"
                   value="${email}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.users.field.emailPlaceholder")}"
                   maxlength="254"
                   autocomplete="email">
        </div>

        <div class="space-y-2">
            <label for="account-first-name" class="label">${localizer.localize("admin.users.field.firstName")}</label>
            <input id="account-first-name"
                   name="firstName"
                   type="text"
                   value="${firstName}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.users.field.firstNamePlaceholder")}"
                   autocomplete="given-name">
        </div>

        <div class="space-y-2">
            <label for="account-last-name" class="label">${localizer.localize("admin.users.field.lastName")}</label>
            <input id="account-last-name"
                   name="lastName"
                   type="text"
                   value="${lastName}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.users.field.lastNamePlaceholder")}"
                   autocomplete="family-name">
        </div>
    </div>

    <div class="border-t pt-4 flex items-center justify-end">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
