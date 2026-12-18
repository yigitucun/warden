@import java.util.List
@import com.yigitucun.warden.admin.web.AdminKeyView
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<AdminKeyView> keys
@param String discoveryUrl
@param String jwksUrl
@param String statusMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.keys.title"),
    content = @`
        <div class="space-y-6">
            <div class="flex items-center justify-between gap-4">
                <div>
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.keys.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.keys.description", realm.name())}</p>
                </div>
                <form method="post"
                      action="/admin/realms/${realm.name()}/keys/rotate"
                      hx-post="/admin/realms/${realm.name()}/keys/rotate"
                      hx-target="#keys-section"
                      hx-swap="outerHTML"
                      hx-confirm="${localizer.text("admin.keys.action.rotateConfirm", realm.name())}">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit" class="btn" data-variant="primary">
                        @template.tag.icon(name = "refresh-cw")
                        <span>${localizer.localize("admin.keys.action.rotate")}</span>
                    </button>
                </form>
            </div>

            <section class="rounded-xl border border-border bg-card p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.keys.endpoints.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.keys.endpoints.description")}</p>
                </div>
                <dl class="grid gap-4 sm:grid-cols-2">
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.keys.endpoints.discovery")}</dt>
                        <dd class="flex items-center gap-2">
                            <span class="font-mono text-xs text-foreground break-all">${discoveryUrl}</span>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-sm"
                                    data-copy-value="${discoveryUrl}"
                                    aria-label="${localizer.text("common.copy")}"
                                    title="${localizer.text("common.copy")}"
                                    onclick="navigator.clipboard?.writeText(this.dataset.copyValue)">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.keys.endpoints.jwks")}</dt>
                        <dd class="flex items-center gap-2">
                            <span class="font-mono text-xs text-foreground break-all">${jwksUrl}</span>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-sm"
                                    data-copy-value="${jwksUrl}"
                                    aria-label="${localizer.text("common.copy")}"
                                    title="${localizer.text("common.copy")}"
                                    onclick="navigator.clipboard?.writeText(this.dataset.copyValue)">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                </dl>
            </section>

            @template.pages.admin.keys.keysSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                keys = keys,
                statusMessage = statusMessage
            )
        </div>
    `
)
