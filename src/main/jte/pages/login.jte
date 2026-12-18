@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param String csrfParameterName
@param String csrfToken
@param boolean hasError = false
@param boolean loggedOut = false

@template.layout.main(title = localizer.text("login.pageTitle", realmDisplayName), content = @`
<main class="min-h-screen bg-muted/40 flex flex-col items-center justify-center px-4 py-12">
    <div class="w-full max-w-sm space-y-6">
        <div class="flex items-center justify-center gap-2 text-foreground">
            @template.tag.icon(name = "shield", className = "size-5 shrink-0")
            <span class="text-base font-semibold tracking-tight">${localizer.localize("app.name")}</span>
        </div>

        <div class="w-full max-w-sm bg-card border border-border rounded-xl shadow-xs p-6 space-y-5">
            <div class="space-y-1">
                <div class="flex items-center justify-between gap-2">
                    <h1 class="text-lg font-semibold tracking-tight text-foreground">${realmDisplayName}</h1>
                    <span class="inline-flex items-center rounded-md bg-muted px-2 py-0.5 font-mono text-xs text-muted-foreground">${realmName}</span>
                </div>
                <p class="text-sm text-muted-foreground">${localizer.localize("login.subtitle")}</p>
            </div>

            @if(hasError)
                <div role="alert" class="alert-destructive px-3 py-2 text-sm">
                    <section>${localizer.localize("login.error.invalidCredentials")}</section>
                </div>
            @endif
            @if(loggedOut)
                <div role="status" class="alert px-3 py-2 text-sm">
                    <section>${localizer.localize("login.status.loggedOut")}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/login" class="form space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <div class="space-y-2">
                    <label for="username" class="label">${localizer.localize("login.field.username")}</label>
                    <input id="username"
                           name="username"
                           type="text"
                           class="input h-9 w-full"
                           placeholder="${localizer.text("login.field.usernamePlaceholder")}"
                           required
                           autocomplete="username"
                           autofocus>
                </div>
                <div class="space-y-2">
                    <label for="password" class="label">${localizer.localize("login.field.password")}</label>
                    <input id="password"
                           name="password"
                           type="password"
                           class="input h-9 w-full"
                           placeholder="${localizer.text("login.field.passwordPlaceholder")}"
                           required
                           autocomplete="current-password">
                </div>
                <button type="submit" class="btn h-9 w-full" data-size="default">${localizer.localize("login.action.signIn")}</button>
            </form>
        </div>
    </div>
</main>
`)
