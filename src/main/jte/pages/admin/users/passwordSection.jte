@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.credential.application.CredentialService
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param boolean hasPassword
@param String passwordErrorMessage = null
@param String passwordStatusMessage = null

!{
    String showPasswordLabel = localizer.text("account.password.toggle.show");
    String hidePasswordLabel = localizer.text("account.password.toggle.hide");
}

<section id="user-password-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
    <div class="space-y-1">
        <div class="flex flex-wrap items-center gap-2">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.password.title")}</h2>
            @if(hasPassword)
                <span class="badge" data-variant="outline">${localizer.localize("admin.users.detail.password.badge.set")}</span>
            @else
                <span class="badge" data-variant="secondary">${localizer.localize("admin.users.detail.password.badge.notSet")}</span>
            @endif
        </div>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.password.subtitle")}</p>
    </div>

    <div class="border-t pt-5">
        <form id="reset-password-form"
              method="post"
              action="/admin/realms/${realm.name()}/users/${user.id().toString()}/password"
              hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/password"
              hx-target="#user-password-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              hx-disabled-elt="find button[type='submit']"
              class="space-y-5">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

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

            <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div class="space-y-2">
                    <label for="user-new-password" class="label">${localizer.localize("admin.users.field.newPassword")}</label>
                    <div class="relative">
                        <input id="user-new-password"
                               name="password"
                               type="password"
                               value=""
                               class="input w-full pr-10"
                               placeholder="${localizer.text("admin.users.field.passwordPlaceholder")}"
                               aria-describedby="user-new-password-help"
                               required
                               minlength="${realm.passwordMinLength()}"
                               maxlength="${CredentialService.MAX_PASSWORD_LENGTH}"
                               autocomplete="new-password">
                        <button type="button"
                                class="group absolute inset-y-0 right-1.5 my-auto inline-flex size-7 items-center justify-center rounded-md text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                data-password-toggle="user-new-password"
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
                    <p id="user-new-password-help" class="text-xs text-muted-foreground">
                        ${localizer.localize("admin.users.field.newPasswordHelp", realm.passwordMinLength(), CredentialService.MAX_PASSWORD_LENGTH)}
                    </p>
                </div>

                <div class="space-y-2">
                    <label for="user-confirm-new-password" class="label">${localizer.localize("admin.users.field.confirmPassword")}</label>
                    <div class="relative">
                        <input id="user-confirm-new-password"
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
                                data-password-toggle="user-confirm-new-password"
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

            <div class="border-t pt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <p class="flex items-center gap-2 text-xs text-muted-foreground">
                    @template.tag.icon(name = "info", className = "size-4 shrink-0")
                    <span>${localizer.localize("admin.users.detail.password.argon2Notice")}</span>
                </p>
                <button type="submit" class="btn shrink-0 self-end sm:self-auto" data-variant="outline">
                    ${localizer.localize("admin.users.detail.password.action")}
                </button>
            </div>
        </form>
    </div>
</section>
