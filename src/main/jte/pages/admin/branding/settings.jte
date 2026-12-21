@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmBranding branding
@param String brandingErrorMessage = null
@param String brandingStatusMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.branding.title"),
    includeBrandingPreview = true,
    content = @`
        <div class="space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.branding.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.branding.description", realm.name())}</p>
            </div>

            <div class="grid gap-6 lg:grid-cols-12 items-start">
                <section class="lg:col-span-7 rounded-xl border bg-card p-5 sm:p-6 space-y-5">
                    @template.pages.admin.branding.brandingForm(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        branding = branding,
                        brandingErrorMessage = brandingErrorMessage,
                        brandingStatusMessage = brandingStatusMessage
                    )
                </section>

                <aside id="branding-preview-root"
                       class="lg:col-span-5 lg:sticky lg:top-20 rounded-xl border bg-card p-5 space-y-4"
                       data-default-app-name="${localizer.text("app.name")}"
                       data-realm-name="${realm.name()}"
                       data-realm-display-name="${realm.displayName() != null ? realm.displayName() : realm.name()}">
                    <div class="flex flex-wrap items-center justify-between gap-2">
                        <h2 class="text-sm font-semibold tracking-tight text-foreground">${localizer.localize("admin.branding.preview.title")}</h2>
                        <div class="flex items-center gap-1" role="group" aria-label="${localizer.text("admin.branding.preview.themeLabel")}">
                            <button type="button"
                                    class="btn"
                                    data-size="xs"
                                    data-variant="secondary"
                                    data-preview-theme="light"
                                    aria-pressed="true">
                                @template.tag.icon(name = "sun", className = "size-3.5 shrink-0", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.branding.preview.light")}</span>
                            </button>
                            <button type="button"
                                    class="btn"
                                    data-size="xs"
                                    data-variant="ghost"
                                    data-preview-theme="dark"
                                    aria-pressed="false">
                                @template.tag.icon(name = "moon", className = "size-3.5 shrink-0", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.branding.preview.dark")}</span>
                            </button>
                        </div>
                    </div>

                    <div class="flex items-center gap-1 border-b pb-3" role="tablist" aria-label="${localizer.text("admin.branding.preview.screenLabel")}">
                        <button type="button"
                                role="tab"
                                class="btn"
                                data-size="xs"
                                data-variant="secondary"
                                data-preview-screen="login"
                                aria-selected="true">
                            ${localizer.localize("admin.branding.preview.screen.login")}
                        </button>
                        <button type="button"
                                role="tab"
                                class="btn"
                                data-size="xs"
                                data-variant="ghost"
                                data-preview-screen="consent"
                                aria-selected="false">
                            ${localizer.localize("admin.branding.preview.screen.consent")}
                        </button>
                        <button type="button"
                                role="tab"
                                class="btn"
                                data-size="xs"
                                data-variant="ghost"
                                data-preview-screen="device"
                                aria-selected="false">
                            ${localizer.localize("admin.branding.preview.screen.device")}
                        </button>
                    </div>

                    <div data-preview-surface
                         class="rounded-lg border bg-background text-foreground p-6 space-y-5 transition-colors">
                        <div class="flex items-center justify-center gap-2 text-foreground">
                            <img data-preview-logo
                                 src=""
                                 alt=""
                                 class="hidden h-7 w-auto max-w-[150px] object-contain">
                            <span data-preview-default-logo class="inline-flex items-center">
                                @template.tag.icon(name = "logo", className = "size-5 shrink-0")
                            </span>
                            <span data-preview-brand-name class="text-sm font-semibold tracking-tight">${localizer.localize("app.name")}</span>
                        </div>

                        <div data-preview-card class="bg-card border rounded-lg p-5 space-y-4">
                            <div class="space-y-1">
                                <div class="flex items-center justify-between gap-2">
                                    <span class="text-sm font-semibold tracking-tight text-foreground truncate">${realm.displayName() != null ? realm.displayName() : realm.name()}</span>
                                    <span class="badge font-mono text-[10px]" data-variant="secondary">${realm.name()}</span>
                                </div>
                                <p data-preview-subtitle-login class="text-xs text-muted-foreground">${localizer.localize("login.subtitle")}</p>
                                <p data-preview-subtitle-consent class="hidden text-xs text-muted-foreground">${localizer.localize("admin.branding.preview.consentSubtitle")}</p>
                                <p data-preview-subtitle-device class="hidden text-xs text-muted-foreground">${localizer.localize("admin.branding.preview.deviceSubtitle")}</p>
                            </div>

                            <div data-preview-panel="login" class="space-y-3">
                                <div class="space-y-1.5">
                                    <span class="block text-xs font-medium text-foreground">${localizer.localize("login.field.username")}</span>
                                    <div class="input w-full text-xs text-muted-foreground flex items-center" aria-hidden="true">alice</div>
                                </div>
                                <div class="space-y-1.5">
                                    <span class="block text-xs font-medium text-foreground">${localizer.localize("login.field.password")}</span>
                                    <div class="input w-full text-xs text-muted-foreground flex items-center" aria-hidden="true">••••••••••••</div>
                                </div>
                                <button type="button" class="btn w-full pointer-events-none" data-variant="primary" tabindex="-1">
                                    ${localizer.localize("login.action.signIn")}
                                </button>
                            </div>

                            <div data-preview-panel="consent" class="hidden space-y-3">
                                <div class="space-y-1.5 text-xs text-muted-foreground">
                                    <p class="font-medium text-foreground">${localizer.localize("admin.branding.preview.consentApp")}</p>
                                    <div class="flex flex-wrap gap-1.5">
                                        <span class="badge font-mono text-[10px]" data-variant="secondary">openid</span>
                                        <span class="badge font-mono text-[10px]" data-variant="secondary">profile</span>
                                        <span class="badge font-mono text-[10px]" data-variant="secondary">email</span>
                                    </div>
                                </div>
                                <div class="grid grid-cols-2 gap-2">
                                    <button type="button" class="btn w-full pointer-events-none" data-variant="outline" tabindex="-1">
                                        ${localizer.localize("admin.branding.preview.deny")}
                                    </button>
                                    <button type="button" class="btn w-full pointer-events-none" data-variant="primary" tabindex="-1">
                                        ${localizer.localize("admin.branding.preview.allow")}
                                    </button>
                                </div>
                            </div>

                            <div data-preview-panel="device" class="hidden space-y-3">
                                <div class="space-y-1.5">
                                    <span class="block text-xs font-medium text-foreground">${localizer.localize("admin.branding.preview.deviceCodeLabel")}</span>
                                    <div class="input w-full font-mono text-xs tracking-widest text-center text-foreground flex items-center justify-center" aria-hidden="true">WDJB-MJHT</div>
                                </div>
                                <button type="button" class="btn w-full pointer-events-none" data-variant="primary" tabindex="-1">
                                    ${localizer.localize("admin.branding.preview.continue")}
                                </button>
                            </div>
                        </div>

                        <footer data-preview-footer class="hidden space-y-1.5 text-center text-xs text-muted-foreground">
                            <p data-preview-footer-text class="hidden"></p>
                            <div data-preview-footer-links class="hidden flex flex-wrap items-center justify-center gap-x-3 gap-y-1">
                                <span data-preview-link-support class="hidden underline-offset-4 underline">${localizer.localize("auth.footer.support")}</span>
                                <span data-preview-link-privacy class="hidden underline-offset-4 underline">${localizer.localize("auth.footer.privacy")}</span>
                                <span data-preview-link-terms class="hidden underline-offset-4 underline">${localizer.localize("auth.footer.terms")}</span>
                            </div>
                        </footer>
                    </div>
                </aside>
            </div>
        </div>
    `
)
