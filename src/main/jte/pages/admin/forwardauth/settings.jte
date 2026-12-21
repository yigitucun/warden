@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param boolean enabled = false
@param String allowedHostsText = ""
@param String endpointUrl
@param String traefikSnippet
@param String caddySnippet
@param String nginxSnippet
@param String forwardAuthErrorMessage = null
@param String forwardAuthStatusMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.forwardAuth.title"),
    content = @`
        <div class="space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.forwardAuth.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.forwardAuth.description", realm.name())}</p>
            </div>

            <div class="grid gap-6 lg:grid-cols-12 items-start">
                <section class="lg:col-span-6 rounded-xl border bg-card p-5 sm:p-6 space-y-5">
                    @template.pages.admin.forwardauth.forwardAuthForm(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        enabled = enabled,
                        allowedHostsText = allowedHostsText,
                        forwardAuthErrorMessage = forwardAuthErrorMessage,
                        forwardAuthStatusMessage = forwardAuthStatusMessage
                    )
                </section>

                <aside class="lg:col-span-6 rounded-xl border bg-card p-5 sm:p-6 space-y-5">
                    <div class="space-y-2">
                        <h2 class="text-sm font-semibold tracking-tight text-foreground">
                            ${localizer.localize("admin.forwardAuth.endpoint.title")}
                        </h2>
                        <div class="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2">
                            <code class="font-mono text-xs text-foreground truncate flex-1">${endpointUrl}</code>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="xs"
                                    data-copy-value="${endpointUrl}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy", className = "size-3.5 shrink-0")
                                <span class="sr-only">${localizer.localize("common.copy")}</span>
                            </button>
                        </div>
                        <p class="text-xs text-muted-foreground">
                            ${localizer.localize("admin.forwardAuth.endpoint.queryHint")}
                        </p>
                    </div>

                    <div role="note" class="rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground space-y-1">
                        <p class="font-medium text-foreground">${localizer.localize("admin.forwardAuth.cookieNote.title")}</p>
                        <p>${localizer.localize("admin.forwardAuth.cookieNote.body")}</p>
                    </div>

                    <div class="space-y-4">
                        <div class="space-y-1.5">
                            <div class="flex items-center justify-between gap-2">
                                <h3 class="text-xs font-medium uppercase tracking-wide text-muted-foreground">Traefik</h3>
                                <button type="button"
                                        class="btn"
                                        data-variant="ghost"
                                        data-size="xs"
                                        data-copy-value="${traefikSnippet}"
                                        data-copied-label="${localizer.text("common.copied")}">
                                    @template.tag.icon(name = "copy", className = "size-3.5 shrink-0", dataIcon = "inline-start")
                                    <span>${localizer.localize("common.copy")}</span>
                                </button>
                            </div>
                            <pre class="rounded-md border bg-muted/40 p-3 font-mono text-xs overflow-x-auto text-foreground"><code>${traefikSnippet}</code></pre>
                        </div>

                        <div class="space-y-1.5">
                            <div class="flex items-center justify-between gap-2">
                                <h3 class="text-xs font-medium uppercase tracking-wide text-muted-foreground">Caddy</h3>
                                <button type="button"
                                        class="btn"
                                        data-variant="ghost"
                                        data-size="xs"
                                        data-copy-value="${caddySnippet}"
                                        data-copied-label="${localizer.text("common.copied")}">
                                    @template.tag.icon(name = "copy", className = "size-3.5 shrink-0", dataIcon = "inline-start")
                                    <span>${localizer.localize("common.copy")}</span>
                                </button>
                            </div>
                            <pre class="rounded-md border bg-muted/40 p-3 font-mono text-xs overflow-x-auto text-foreground"><code>${caddySnippet}</code></pre>
                        </div>

                        <div class="space-y-1.5">
                            <div class="flex items-center justify-between gap-2">
                                <h3 class="text-xs font-medium uppercase tracking-wide text-muted-foreground">Nginx</h3>
                                <button type="button"
                                        class="btn"
                                        data-variant="ghost"
                                        data-size="xs"
                                        data-copy-value="${nginxSnippet}"
                                        data-copied-label="${localizer.text("common.copied")}">
                                    @template.tag.icon(name = "copy", className = "size-3.5 shrink-0", dataIcon = "inline-start")
                                    <span>${localizer.localize("common.copy")}</span>
                                </button>
                            </div>
                            <pre class="rounded-md border bg-muted/40 p-3 font-mono text-xs overflow-x-auto text-foreground"><code>${nginxSnippet}</code></pre>
                        </div>
                    </div>
                </aside>
            </div>
        </div>
    `
)
