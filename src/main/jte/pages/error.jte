@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param int statusCode
@param String errorTitle
@param String errorDescription

@template.layout.main(
    title = localizer.text("error.pageTitle", statusCode, errorTitle),
    content = @`
        <main class="min-h-screen flex flex-col items-center justify-center px-6 py-12 bg-background">
            <div class="w-full max-w-md space-y-6">
                <div class="flex items-center justify-center gap-2 text-foreground font-semibold tracking-tight">
                    @template.tag.icon(name = "logo", className = "size-6 shrink-0")
                    <span class="text-lg">${localizer.localize("app.name")}</span>
                </div>

                <section class="rounded-xl border bg-card p-8 text-center space-y-5">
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
                        <a href="/admin" class="btn w-full sm:w-auto" data-variant="primary">
                            @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                            <span>${localizer.localize("error.action.backToAdmin")}</span>
                        </a>
                    </div>
                </section>
            </div>
        </main>
    `
)
