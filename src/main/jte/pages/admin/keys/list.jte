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
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.keys.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.keys.description", realm.name())}</p>
                </div>
                @if(!keys.isEmpty())
                    <form method="post"
                          action="/admin/realms/${realm.name()}/keys/rotate"
                          hx-post="/admin/realms/${realm.name()}/keys/rotate"
                          hx-target="#keys-section"
                          hx-swap="outerHTML"
                          hx-disinherit="hx-target hx-swap"
                          hx-disabled-elt="find button[type='submit']"
                          hx-confirm="${localizer.text("admin.keys.action.rotateConfirm", realm.name())}"
                          data-confirm-title="${localizer.text("admin.keys.action.rotate")}"
                          data-confirm-label="${localizer.text("admin.keys.action.rotate")}"
                          class="shrink-0 self-start sm:self-auto">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <button type="submit" class="btn" data-variant="primary">
                            @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.keys.action.rotate")}</span>
                        </button>
                    </form>
                @endif
            </div>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.keys.endpoints.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.keys.endpoints.description")}</p>
                </div>
                <dl class="grid gap-4 lg:grid-cols-2">
                    <div class="space-y-1 min-w-0">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.keys.endpoints.discovery")}</dt>
                        <dd class="flex items-center gap-1.5 min-w-0">
                            <span class="font-mono text-xs text-foreground break-all">${discoveryUrl}</span>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-xs"
                                    data-copy-value="${discoveryUrl}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.keys.endpoints.discovery")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1 min-w-0">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.keys.endpoints.jwks")}</dt>
                        <dd class="flex items-center gap-1.5 min-w-0">
                            <span class="font-mono text-xs text-foreground break-all">${jwksUrl}</span>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-xs"
                                    data-copy-value="${jwksUrl}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.keys.endpoints.jwks")}"
                                    title="${localizer.text("common.copy")}">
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
