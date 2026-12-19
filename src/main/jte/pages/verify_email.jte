@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param boolean verified = false

@template.layout.main(title = localizer.text("verifyEmail.pageTitle", realmDisplayName), content = @`
<main class="min-h-screen bg-muted/40 flex flex-col items-center justify-center px-4 py-12">
    <div class="w-full max-w-sm space-y-6">
        <div class="flex items-center justify-center gap-2 text-foreground">
            @template.tag.icon(name = "logo", className = "size-5 shrink-0")
            <span class="text-base font-semibold tracking-tight">${localizer.localize("app.name")}</span>
        </div>

        <div class="bg-card border rounded-xl p-6 space-y-6">
            <div class="flex flex-wrap items-center justify-between gap-2">
                <h1 class="text-lg font-semibold tracking-tight text-foreground min-w-0 truncate">${realmDisplayName}</h1>
                <span class="badge font-mono shrink-0" data-variant="secondary">${realmName}</span>
            </div>

            @if(verified)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("verifyEmail.success.title")}</h2>
                    <section>${localizer.localize("verifyEmail.success.description")}</section>
                </div>
            @else
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("verifyEmail.error.title")}</h2>
                    <section>${localizer.localize("verifyEmail.error.description")}</section>
                </div>
            @endif

            <a href="/realms/${realmName}/login" class="btn w-full" data-variant="primary" data-size="default">
                ${localizer.localize("verifyEmail.action.continueToLogin")}
            </a>
        </div>
    </div>
</main>
`)
