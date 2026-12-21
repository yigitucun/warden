@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param int statusCode
@param String errorTitle
@param String errorDescription
@param String realmName = null
@param RealmBranding realmBranding = null

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("error.pageTitle", statusCode, errorTitle),
    realmName = realmName,
    branding = realmBranding,
    maxWidthClass = "max-w-md",
    content = @`
        <section class="rounded-lg border bg-card p-8 text-center space-y-5">
            <div class="flex flex-col items-center gap-3">
                <div class="size-12 rounded-full border bg-muted/50 flex items-center justify-center text-muted-foreground">
                    @if(statusCode == 403 || statusCode == 401)
                        @template.tag.icon(name = "lock", className = "size-5 shrink-0")
                    @elseif(statusCode >= 500)
                        @template.tag.icon(name = "alert-triangle", className = "size-5 shrink-0")
                    @else
                        @template.tag.icon(name = "alert-circle", className = "size-5 shrink-0")
                    @endif
                </div>
                <span class="badge font-mono" data-variant="secondary">${statusCode}</span>
            </div>

            <div class="space-y-2">
                <h1 class="text-xl font-semibold tracking-tight text-foreground">${errorTitle}</h1>
                <p class="text-sm text-muted-foreground leading-relaxed">${errorDescription}</p>
            </div>

            <div class="pt-2">
                @if(realmName != null && !realmName.isBlank())
                    <a href="/realms/${realmName}/login" class="btn w-full sm:w-auto" data-variant="primary">
                        @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                        <span>${localizer.localize("forgotPassword.action.backToLogin")}</span>
                    </a>
                @else
                    <a href="/admin" class="btn w-full sm:w-auto" data-variant="primary">
                        @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                        <span>${localizer.localize("error.action.backToAdmin")}</span>
                    </a>
                @endif
            </div>
        </section>
    `
)
