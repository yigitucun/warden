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
    wideContent = true,
    content = @`
        <div class="space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.branding.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.branding.description", realm.name())}</p>
            </div>

            <div class="grid gap-6 lg:grid-cols-12 items-stretch">
                <section class="lg:col-span-5 rounded-xl border bg-card p-5 sm:p-6 flex flex-col">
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
                       class="lg:col-span-7 rounded-xl border bg-card p-4 sm:p-5 flex flex-col gap-4"
                       data-default-app-name="${localizer.text("app.name")}"
                       data-realm-name="${realm.name()}"
                       data-realm-display-name="${realm.displayName() != null ? realm.displayName() : realm.name()}">
                    <div class="flex flex-wrap items-center justify-between gap-3">
                        <div class="inline-flex items-center rounded-lg bg-muted p-1 gap-0.5"
                             role="tablist"
                             aria-label="${localizer.text("admin.branding.preview.screenLabel")}">
                            <button type="button"
                                    role="tab"
                                    class="segmented-pill"
                                    data-preview-screen="login"
                                    data-active="true"
                                    aria-selected="true">
                                ${localizer.localize("admin.branding.preview.screen.login")}
                            </button>
                            <button type="button"
                                    role="tab"
                                    class="segmented-pill"
                                    data-preview-screen="consent"
                                    data-active="false"
                                    aria-selected="false">
                                ${localizer.localize("admin.branding.preview.screen.consent")}
                            </button>
                            <button type="button"
                                    role="tab"
                                    class="segmented-pill"
                                    data-preview-screen="device"
                                    data-active="false"
                                    aria-selected="false">
                                ${localizer.localize("admin.branding.preview.screen.device")}
                            </button>
                        </div>

                        <div class="inline-flex items-center rounded-lg bg-muted p-1 gap-0.5"
                             role="group"
                             aria-label="${localizer.text("admin.branding.preview.themeLabel")}">
                            <button type="button"
                                    class="segmented-pill segmented-pill-contrast"
                                    data-preview-theme-btn="light"
                                    data-active="true"
                                    aria-pressed="true">
                                @template.tag.icon(name = "sun", className = "size-3.5 shrink-0")
                                <span>${localizer.localize("admin.branding.preview.light")}</span>
                            </button>
                            <button type="button"
                                    class="segmented-pill segmented-pill-contrast"
                                    data-preview-theme-btn="dark"
                                    data-active="false"
                                    aria-pressed="false">
                                @template.tag.icon(name = "moon", className = "size-3.5 shrink-0")
                                <span>${localizer.localize("admin.branding.preview.dark")}</span>
                            </button>
                        </div>
                    </div>

                    <div class="rounded-xl border overflow-hidden flex-1 flex flex-col min-h-[540px]">
                        <div class="border-b bg-muted/50 px-3 py-2 flex items-center gap-3">
                            <div class="flex items-center gap-1.5 shrink-0" aria-hidden="true">
                                <span class="size-2.5 rounded-full bg-border"></span>
                                <span class="size-2.5 rounded-full bg-border"></span>
                                <span class="size-2.5 rounded-full bg-border"></span>
                            </div>

                            <div class="flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1 text-xs font-medium text-foreground max-w-[180px] shrink-0">
                                <img data-preview-favicon
                                     src=""
                                     alt=""
                                     class="hidden size-3.5 shrink-0 object-contain">
                                <span data-preview-default-favicon class="inline-flex items-center shrink-0">
                                    @template.tag.icon(name = "logo", className = "size-3.5 shrink-0")
                                </span>
                                <span data-preview-tab-title class="truncate">
                                    ${branding.displayName() != null ? branding.displayName() : localizer.text("app.name")}
                                </span>
                            </div>

                            <div class="flex-1 min-w-0 rounded-md border bg-background/80 px-2.5 py-1 font-mono text-[11px] text-muted-foreground flex items-center gap-1.5">
                                @template.tag.icon(name = "lock", className = "size-3 shrink-0 opacity-60")
                                <span data-preview-address class="truncate">/realms/${realm.name()}/login</span>
                            </div>
                        </div>

                        <div data-preview-surface
                             data-preview-theme="light"
                             class="branding-preview-surface flex-1 flex flex-col items-center justify-center p-6 sm:p-10 gap-6 transition-colors">
                            <div class="flex items-center justify-center gap-2.5">
                                <img data-preview-logo
                                     src=""
                                     alt=""
                                     class="hidden h-8 w-auto max-w-[160px] object-contain">
                                <span data-preview-default-logo class="inline-flex items-center">
                                    @template.tag.icon(name = "logo", className = "size-6 shrink-0")
                                </span>
                                <span data-preview-brand-name class="text-base font-semibold tracking-tight">${localizer.localize("app.name")}</span>
                            </div>

                            <div data-preview-card class="branding-preview-card w-full max-w-sm border p-6 space-y-5">
                                <div class="space-y-1">
                                    <div class="flex items-center justify-between gap-2">
                                        <span class="text-base font-semibold tracking-tight truncate">${realm.displayName() != null ? realm.displayName() : realm.name()}</span>
                                        <span class="branding-preview-badge font-mono text-[10px]">${realm.name()}</span>
                                    </div>
                                    <p data-preview-subtitle-login class="branding-preview-muted text-xs">${localizer.localize("login.subtitle")}</p>
                                    <p data-preview-subtitle-consent class="hidden branding-preview-muted text-xs">${localizer.localize("admin.branding.preview.consentSubtitle")}</p>
                                    <p data-preview-subtitle-device class="hidden branding-preview-muted text-xs">${localizer.localize("admin.branding.preview.deviceSubtitle")}</p>
                                </div>

                                <div data-preview-panel="login" class="space-y-3.5">
                                    <div class="space-y-1.5">
                                        <span class="block text-xs font-medium">${localizer.localize("login.field.username")}</span>
                                        <div class="branding-preview-input text-xs" aria-hidden="true">alice</div>
                                    </div>
                                    <div class="space-y-1.5">
                                        <span class="block text-xs font-medium">${localizer.localize("login.field.password")}</span>
                                        <div class="branding-preview-input text-xs" aria-hidden="true">••••••••••••</div>
                                    </div>
                                    <button type="button" class="branding-preview-btn-primary w-full pointer-events-none" tabindex="-1">
                                        ${localizer.localize("login.action.signIn")}
                                    </button>
                                </div>

                                <div data-preview-panel="consent" class="hidden space-y-4">
                                    <div class="space-y-2 text-xs">
                                        <p class="font-medium">${localizer.localize("admin.branding.preview.consentApp")}</p>
                                        <div class="flex flex-wrap gap-1.5">
                                            <span class="branding-preview-badge font-mono text-[10px]">openid</span>
                                            <span class="branding-preview-badge font-mono text-[10px]">profile</span>
                                            <span class="branding-preview-badge font-mono text-[10px]">email</span>
                                        </div>
                                    </div>
                                    <div class="grid grid-cols-2 gap-2.5">
                                        <button type="button" class="branding-preview-btn-outline w-full pointer-events-none" tabindex="-1">
                                            ${localizer.localize("admin.branding.preview.deny")}
                                        </button>
                                        <button type="button" class="branding-preview-btn-primary w-full pointer-events-none" tabindex="-1">
                                            ${localizer.localize("admin.branding.preview.allow")}
                                        </button>
                                    </div>
                                </div>

                                <div data-preview-panel="device" class="hidden space-y-4">
                                    <div class="space-y-1.5">
                                        <span class="block text-xs font-medium">${localizer.localize("admin.branding.preview.deviceCodeLabel")}</span>
                                        <div class="branding-preview-input branding-preview-input-code font-mono text-sm tracking-widest justify-center" aria-hidden="true">WDJB-MJHT</div>
                                    </div>
                                    <button type="button" class="branding-preview-btn-primary w-full pointer-events-none" tabindex="-1">
                                        ${localizer.localize("admin.branding.preview.continue")}
                                    </button>
                                </div>
                            </div>

                            <footer data-preview-footer class="hidden space-y-1.5 text-center text-xs branding-preview-muted">
                                <p data-preview-footer-text class="hidden"></p>
                                <div data-preview-footer-links class="hidden flex flex-wrap items-center justify-center gap-x-2 gap-y-1">
                                    <span data-preview-link-support class="hidden underline-offset-4 underline">${localizer.localize("auth.footer.support")}</span>
                                    <span data-preview-sep-1 class="hidden" aria-hidden="true">·</span>
                                    <span data-preview-link-privacy class="hidden underline-offset-4 underline">${localizer.localize("auth.footer.privacy")}</span>
                                    <span data-preview-sep-2 class="hidden" aria-hidden="true">·</span>
                                    <span data-preview-link-terms class="hidden underline-offset-4 underline">${localizer.localize("auth.footer.terms")}</span>
                                </div>
                            </footer>
                        </div>
                    </div>
                </aside>
            </div>
        </div>
    `
)
