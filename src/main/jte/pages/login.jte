@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param String csrfParameterName
@param String csrfToken
@param boolean hasError = false
@param boolean loggedOut = false
@param boolean registered = false
@param boolean registeredVerifyRequired = false
@param boolean passwordReset = false
@param boolean registrationEnabled = false
@param boolean passwordResetEnabled = false

@template.layout.main(title = localizer.text("login.pageTitle", realmDisplayName), content = @`
<main class="min-h-screen bg-muted/40 flex flex-col items-center justify-center px-4 py-12">
    <div class="w-full max-w-sm space-y-6">
        <div class="flex items-center justify-center gap-2 text-foreground">
            @template.tag.icon(name = "logo", className = "size-5 shrink-0")
            <span class="text-base font-semibold tracking-tight">${localizer.localize("app.name")}</span>
        </div>

        <div class="bg-card border rounded-xl p-6 space-y-6">
            <div class="space-y-1">
                <div class="flex flex-wrap items-center justify-between gap-2">
                    <h1 class="text-lg font-semibold tracking-tight text-foreground min-w-0 truncate">${realmDisplayName}</h1>
                    <span class="badge font-mono shrink-0" data-variant="secondary">${realmName}</span>
                </div>
                <p class="text-sm text-muted-foreground">${localizer.localize("login.subtitle")}</p>
            </div>

            @if(hasError)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("login.error.title")}</h2>
                    <section>${localizer.localize("login.error.invalidCredentials")}</section>
                </div>
            @endif
            @if(loggedOut)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("login.status.title")}</h2>
                    <section>${localizer.localize("login.status.loggedOut")}</section>
                </div>
            @endif
            @if(registered)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                    <section>
                        @if(registeredVerifyRequired)
                            ${localizer.localize("login.status.registeredVerify")}
                        @else
                            ${localizer.localize("login.status.registered")}
                        @endif
                    </section>
                </div>
            @endif
            @if(passwordReset)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                    <section>${localizer.localize("login.status.passwordReset")}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/login" class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <div class="space-y-2">
                    <label for="username" class="label">${localizer.localize("login.field.username")}</label>
                    <input id="username"
                           name="username"
                           type="text"
                           class="input w-full"
                           placeholder="${localizer.text("login.field.usernamePlaceholder")}"
                           required
                           autocomplete="username"
                           autofocus>
                </div>
                <div class="space-y-2">
                    <div class="flex items-center justify-between gap-2">
                        <label for="password" class="label">${localizer.localize("login.field.password")}</label>
                        @if(passwordResetEnabled)
                            <a href="/realms/${realmName}/forgot-password"
                               class="text-xs text-muted-foreground hover:text-foreground underline-offset-4 hover:underline">
                                ${localizer.localize("login.action.forgotPassword")}
                            </a>
                        @endif
                    </div>
                    <input id="password"
                           name="password"
                           type="password"
                           class="input w-full"
                           placeholder="${localizer.text("login.field.passwordPlaceholder")}"
                           required
                           autocomplete="current-password">
                </div>
                <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("login.action.signIn")}
                </button>
            </form>

            @if(registrationEnabled)
                <div class="border-t pt-4 text-center text-sm text-muted-foreground">
                    <span>${localizer.localize("login.prompt.noAccount")}</span>
                    <a href="/realms/${realmName}/register"
                       class="ms-1 font-medium text-foreground underline-offset-4 hover:underline">
                        ${localizer.localize("login.action.createAccount")}
                    </a>
                </div>
            @endif
        </div>
    </div>
</main>
`)
