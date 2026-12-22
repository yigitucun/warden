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

!{
    String formattedCaddySnippet = caddySnippet.replace(
        "    copy_headers X-Warden-User X-Warden-Subject X-Warden-Email X-Warden-Roles X-Warden-Groups X-Warden-Realm",
        "    copy_headers {\n        X-Warden-User\n        X-Warden-Subject\n        X-Warden-Email\n        X-Warden-Roles\n        X-Warden-Groups\n        X-Warden-Realm\n    }"
    );
}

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
                <div class="lg:col-span-5 space-y-6">
                    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
                        <h2 class="text-base font-semibold tracking-tight text-foreground">
                            ${localizer.localize("admin.forwardAuth.settings.title")}
                        </h2>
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

                    <aside role="note" class="rounded-xl border bg-card p-5 space-y-2">
                        <div class="flex items-center gap-2 text-sm font-semibold tracking-tight text-foreground">
                            @template.tag.icon(name = "info", className = "size-4 shrink-0 text-muted-foreground")
                            <h2>${localizer.localize("admin.forwardAuth.cookieNote.title")}</h2>
                        </div>
                        <p class="text-xs leading-relaxed text-muted-foreground">
                            ${localizer.localize("admin.forwardAuth.cookieNote.body")}
                        </p>
                    </aside>
                </div>

                <section class="lg:col-span-7 rounded-xl border bg-card p-5 sm:p-6 space-y-5" data-proxy-tabs>
                    <h2 class="text-base font-semibold tracking-tight text-foreground">
                        ${localizer.localize("admin.forwardAuth.integration.title")}
                    </h2>

                    <div class="space-y-2">
                        <h3 class="text-xs font-medium text-muted-foreground">
                            ${localizer.localize("admin.forwardAuth.endpoint.title")}
                        </h3>
                        <div class="flex items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2">
                            <span class="badge font-mono text-[10px] shrink-0" data-variant="secondary">GET</span>
                            <code class="font-mono text-xs text-foreground truncate flex-1">${endpointUrl}</code>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="xs"
                                    data-copy-value="${endpointUrl}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy", className = "size-3.5 shrink-0", dataIcon = "inline-start")
                                <span>${localizer.localize("common.copy")}</span>
                            </button>
                        </div>
                        <p class="text-xs text-muted-foreground">
                            ${localizer.localize("admin.forwardAuth.endpoint.queryHint")}
                        </p>
                    </div>

                    <div class="space-y-3 border-t pt-4">
                        <div class="inline-flex items-center rounded-lg bg-muted p-1 gap-0.5"
                             role="tablist"
                             aria-label="${localizer.text("admin.forwardAuth.integration.title")}">
                            <button type="button"
                                    role="tab"
                                    id="proxy-tab-traefik"
                                    aria-controls="proxy-panel-traefik"
                                    aria-selected="true"
                                    data-proxy-tab="traefik"
                                    data-active="true"
                                    class="segmented-pill">
                                Traefik
                            </button>
                            <button type="button"
                                    role="tab"
                                    id="proxy-tab-caddy"
                                    aria-controls="proxy-panel-caddy"
                                    aria-selected="false"
                                    data-proxy-tab="caddy"
                                    data-active="false"
                                    class="segmented-pill">
                                Caddy
                            </button>
                            <button type="button"
                                    role="tab"
                                    id="proxy-tab-nginx"
                                    aria-controls="proxy-panel-nginx"
                                    aria-selected="false"
                                    data-proxy-tab="nginx"
                                    data-active="false"
                                    class="segmented-pill">
                                Nginx
                            </button>
                        </div>

                        <div class="proxy-code-container relative rounded-lg border overflow-hidden">
                            <button type="button"
                                    class="proxy-code-copy-btn btn"
                                    data-variant="ghost"
                                    data-size="xs"
                                    data-proxy-copy
                                    data-copy-value="${traefikSnippet}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy", className = "size-3.5 shrink-0", dataIcon = "inline-start")
                                <span>${localizer.localize("common.copy")}</span>
                            </button>

                            <pre id="proxy-panel-traefik"
                                 role="tabpanel"
                                 aria-labelledby="proxy-tab-traefik"
                                 data-proxy-panel="traefik"
                                 class="proxy-code-pre"><code>${traefikSnippet}</code></pre>

                            <pre id="proxy-panel-caddy"
                                 role="tabpanel"
                                 aria-labelledby="proxy-tab-caddy"
                                 data-proxy-panel="caddy"
                                 class="proxy-code-pre hidden"><code>${formattedCaddySnippet}</code></pre>

                            <pre id="proxy-panel-nginx"
                                 role="tabpanel"
                                 aria-labelledby="proxy-tab-nginx"
                                 data-proxy-panel="nginx"
                                 class="proxy-code-pre hidden"><code>${nginxSnippet}</code></pre>
                        </div>
                    </div>
                </section>
            </div>
        </div>
    `
)
