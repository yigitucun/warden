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
                    <button type="button"
                            class="btn shrink-0 self-start sm:self-auto"
                            data-variant="primary"
                            data-dialog-open="rotate-key-dialog">
                        @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.keys.action.rotate")}</span>
                    </button>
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

            <dialog id="rotate-key-dialog"
                    class="dialog"
                    aria-labelledby="rotate-key-dialog-title"
                    aria-describedby="rotate-key-dialog-desc">
                <div class="sm:max-w-lg">
                    <header>
                        <h2 id="rotate-key-dialog-title">${localizer.localize(keys.isEmpty() ? "admin.keys.action.generate" : "admin.keys.rotateModal.title")}</h2>
                        <p id="rotate-key-dialog-desc">${localizer.localize("admin.keys.rotateModal.description", realm.name())}</p>
                    </header>
                    <section class="overflow-y-auto">
                        <form id="rotate-key-form"
                              method="post"
                              action="/admin/realms/${realm.name()}/keys/rotate"
                              hx-post="${keys.isEmpty() ? null : "/admin/realms/" + realm.name() + "/keys/rotate"}"
                              hx-target="${keys.isEmpty() ? null : "#keys-section"}"
                              hx-swap="${keys.isEmpty() ? null : "outerHTML"}"
                              hx-disinherit="${keys.isEmpty() ? null : "hx-target hx-swap"}"
                              hx-disabled-elt="#rotate-key-submit"
                              data-close-dialog-on-success="${keys.isEmpty() ? null : "rotate-key-dialog"}"
                              class="space-y-4">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                            <fieldset class="fieldset">
                                <legend data-variant="label">${localizer.localize("admin.keys.field.algorithm")}</legend>
                                <div role="radiogroup" class="grid gap-2.5">
                                    <label for="key-alg-rs256" class="flex">
                                        <span class="field" data-orientation="horizontal">
                                            <span class="min-w-0">
                                                <strong id="key-alg-rs256-label" class="font-mono text-sm">${localizer.localize("admin.keys.alg.RS256.title")}</strong>
                                                <span id="key-alg-rs256-description">${localizer.localize("admin.keys.alg.RS256.description")}</span>
                                            </span>
                                            <input type="radio" class="input" id="key-alg-rs256" name="algorithm" value="RS256" checked
                                                   aria-labelledby="key-alg-rs256-label" aria-describedby="key-alg-rs256-description" />
                                        </span>
                                    </label>
                                    <label for="key-alg-es256" class="flex">
                                        <span class="field" data-orientation="horizontal">
                                            <span class="min-w-0">
                                                <strong id="key-alg-es256-label" class="font-mono text-sm">${localizer.localize("admin.keys.alg.ES256.title")}</strong>
                                                <span id="key-alg-es256-description">${localizer.localize("admin.keys.alg.ES256.description")}</span>
                                            </span>
                                            <input type="radio" class="input" id="key-alg-es256" name="algorithm" value="ES256"
                                                   aria-labelledby="key-alg-es256-label" aria-describedby="key-alg-es256-description" />
                                        </span>
                                    </label>
                                    <label for="key-alg-eddsa" class="flex">
                                        <span class="field" data-orientation="horizontal">
                                            <span class="min-w-0">
                                                <strong id="key-alg-eddsa-label" class="font-mono text-sm">${localizer.localize("admin.keys.alg.EdDSA.title")}</strong>
                                                <span id="key-alg-eddsa-description">${localizer.localize("admin.keys.alg.EdDSA.description")}</span>
                                            </span>
                                            <input type="radio" class="input" id="key-alg-eddsa" name="algorithm" value="EdDSA"
                                                   aria-labelledby="key-alg-eddsa-label" aria-describedby="key-alg-eddsa-description" />
                                        </span>
                                    </label>
                                </div>
                            </fieldset>
                        </form>
                    </section>
                    <footer>
                        <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                        <button type="submit" id="rotate-key-submit" form="rotate-key-form" class="btn" data-variant="primary">
                            @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start")
                            <span>${localizer.localize(keys.isEmpty() ? "admin.keys.action.generate" : "admin.keys.action.rotate")}</span>
                        </button>
                    </footer>
                    <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-dialog-close>
                        @template.tag.icon(name = "close")
                    </button>
                </div>
            </dialog>
        </div>
    `
)
