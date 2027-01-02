@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.branding.domain.BrandingFontFamily
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Borders
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.CaptchaWidgetTheme
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Colors
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Fonts
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.LinkStyle
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.LogoPosition
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Page
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.PageLayout
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.ShapeStyle
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.SocialButtonsLayout
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.TextAlignment
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Widget
@import com.yigitucun.warden.branding.domain.BrandingThemePresets
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmBranding branding
@param BrandingThemeConfig effectiveTheme
@param String initialThemeJson
@param String initialBrandJson
@param String presetsJson
@param String fontsJson
@param List<BrandingThemePresets.ThemePreset> presets
@param BrandingFontFamily[] fonts
@param String studioErrorMessage = null

!{
    Colors colors = effectiveTheme.colors();
    Fonts fontCfg = effectiveTheme.fonts();
    Borders borders = effectiveTheme.borders();
    Widget widget = effectiveTheme.widget();
    Page page = effectiveTheme.page();
    String realmFallbackDisplayName = (realm.displayName() != null && !realm.displayName().isBlank())
            ? realm.displayName()
            : localizer.text("app.name");
    String brandDisplayName = localizer.effectiveBrandName(branding, realm.displayName());
    boolean readOnly = layout.readOnly();
}

@template.layout.studio(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.branding.studio.title"),
    studioScript = "/js/branding-studio.js",
    content = @`
        <div id="branding-theme-studio"
             class="flex-1 min-h-0 flex flex-col overflow-hidden bg-background text-foreground"
             data-realm-name="${realm.name()}"
             data-realm-display-name="${brandDisplayName}"
             data-realm-fallback-display-name="${realmFallbackDisplayName}"
             data-save-url="/admin/realms/${realm.name()}/branding/theme-studio"
             data-csrf-header="${layout.csrfHeaderName()}"
             data-csrf-token="${layout.csrfToken()}"
             data-read-only="${readOnly ? "true" : "false"}"
             data-initial-theme="${initialThemeJson}"
             data-initial-brand="${initialBrandJson}"
             data-presets="${presetsJson}"
             data-fonts="${fontsJson}"
             data-default-preset-id="${BrandingThemePresets.WARDEN_DARK_ID}"
             data-msg-live="${localizer.text("admin.branding.studio.status.live")}"
             data-msg-unsaved="${localizer.text("admin.branding.studio.status.unsaved")}"
             data-msg-saving="${localizer.text("admin.branding.studio.status.saving")}"
             data-msg-saved="${localizer.text("admin.branding.studio.toast.saved")}"
             data-msg-discarded="${localizer.text("admin.branding.studio.toast.discarded")}"
             data-msg-reset="${localizer.text("admin.branding.studio.toast.reset")}"
             data-msg-preset-applied="${localizer.text("admin.branding.studio.toast.presetApplied")}"
             data-msg-save-error="${localizer.text("admin.branding.studio.toast.saveError")}"
             data-msg-unsaved-confirm="${localizer.text("admin.branding.studio.unsavedLeaveWarning")}">

            <%-- Top Utility Bar --%>
            <header class="h-14 shrink-0 border-b border-border bg-background px-4 flex items-center justify-between gap-4">
                <div class="flex items-center gap-3 min-w-0">
                    <a href="/admin/realms/${realm.name()}/branding"
                       class="btn shrink-0"
                       data-variant="ghost"
                       data-studio-back-link
                       aria-label="${localizer.text("admin.branding.studio.action.back")}"
                       title="${localizer.text("admin.branding.studio.action.back")}">
                        @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                        <span class="hidden sm:inline">${localizer.localize("admin.branding.studio.action.back")}</span>
                    </a>
                    <span class="h-5 w-px bg-border shrink-0" aria-hidden="true"></span>
                    <h1 class="text-sm font-semibold tracking-tight truncate">${localizer.localize("admin.branding.studio.title")}</h1>
                    <span class="badge font-mono text-xs shrink-0" data-variant="outline">${realm.name()}</span>
                </div>

                <div class="flex items-center gap-2 shrink-0">
                    <div class="flex items-center gap-1" role="group" aria-label="${localizer.text("admin.branding.studio.screen.label")}">
                        <button type="button"
                                class="btn"
                                data-variant="outline"
                                data-size="icon-sm"
                                data-studio-prev-screen
                                aria-label="${localizer.text("admin.branding.studio.screen.prev")}">
                            @template.tag.icon(name = "chevron-left", className = "size-3.5 shrink-0")
                        </button>
                        <select class="select"
                                data-size="sm"
                                data-studio-screen-select
                                aria-label="${localizer.text("admin.branding.studio.screen.label")}">
                            <option value="login" selected>${localizer.localize("admin.branding.studio.screen.login")}</option>
                            <option value="signup">${localizer.localize("admin.branding.studio.screen.signup")}</option>
                            <option value="mfa">${localizer.localize("admin.branding.studio.screen.mfa")}</option>
                            <option value="passkey">${localizer.localize("admin.branding.studio.screen.passkey")}</option>
                            <option value="passwordless">${localizer.localize("admin.branding.studio.screen.passwordless")}</option>
                            <option value="forgot-password">${localizer.localize("admin.branding.studio.screen.forgotPassword")}</option>
                            <option value="consent">${localizer.localize("admin.branding.studio.screen.consent")}</option>
                            <option value="device-code">${localizer.localize("admin.branding.studio.screen.deviceCode")}</option>
                        </select>
                        <span class="hidden md:inline-block px-1.5 text-xs text-muted-foreground tabular-nums select-none"
                              data-studio-screen-counter>1 / 8</span>
                        <button type="button"
                                class="btn"
                                data-variant="outline"
                                data-size="icon-sm"
                                data-studio-next-screen
                                aria-label="${localizer.text("admin.branding.studio.screen.next")}">
                            @template.tag.icon(name = "chevron-right", className = "size-3.5 shrink-0")
                        </button>
                    </div>

                    <span class="hidden sm:inline-block h-5 w-px bg-border shrink-0" aria-hidden="true"></span>

                    <div class="hidden sm:inline-flex items-center rounded-lg bg-muted p-0.5 gap-0.5"
                         role="group"
                         aria-label="${localizer.text("admin.branding.studio.viewport.label")}">
                        <button type="button"
                                class="segmented-pill"
                                data-studio-viewport="desktop"
                                data-active="true"
                                aria-pressed="true"
                                title="${localizer.text("admin.branding.studio.viewport.desktop")}">
                            @template.tag.icon(name = "monitor", className = "size-3.5 shrink-0")
                            <span class="hidden lg:inline">${localizer.localize("admin.branding.studio.viewport.desktop")}</span>
                        </button>
                        <button type="button"
                                class="segmented-pill"
                                data-studio-viewport="mobile"
                                data-active="false"
                                aria-pressed="false"
                                title="${localizer.text("admin.branding.studio.viewport.mobile")}">
                            @template.tag.icon(name = "smartphone", className = "size-3.5 shrink-0")
                            <span class="hidden lg:inline">${localizer.localize("admin.branding.studio.viewport.mobile")}</span>
                        </button>
                    </div>
                </div>

                <div class="flex items-center gap-2 shrink-0">
                    <span class="hidden xl:inline-flex items-center gap-1.5 text-xs text-muted-foreground me-1"
                          role="status"
                          aria-live="polite"
                          data-studio-dirty-indicator
                          data-dirty="false">
                        <span class="studio-status-dot" aria-hidden="true"></span>
                        <span data-studio-dirty-text>${localizer.localize("admin.branding.studio.status.live")}</span>
                    </span>

                    <a href="/realms/${realm.name()}/login"
                       target="_blank"
                       rel="noopener noreferrer"
                       class="btn"
                       data-variant="outline">
                        <span>${localizer.localize("admin.branding.studio.action.try")}</span>
                        @template.tag.icon(name = "external-link", dataIcon = "inline-end")
                    </a>

                    @if(!readOnly)
                        <button type="button"
                                class="btn"
                                data-variant="ghost"
                                data-studio-reset-open
                                aria-label="${localizer.text("admin.branding.action.reset")}"
                                title="${localizer.text("admin.branding.action.reset")}">
                            @template.tag.icon(name = "rotate-ccw", dataIcon = "inline-start")
                            <span class="hidden 2xl:inline">${localizer.localize("admin.branding.action.reset")}</span>
                        </button>

                        <button type="button"
                                class="btn"
                                data-variant="outline"
                                data-studio-discard
                                disabled>
                            ${localizer.localize("admin.branding.studio.action.discard")}
                        </button>

                        <button type="submit"
                                form="branding-studio-save-form"
                                class="btn"
                                data-variant="primary"
                                data-studio-save
                                disabled>
                            ${localizer.localize("admin.branding.studio.action.savePublish")}
                        </button>
                    @endif
                </div>
            </header>

            @if(studioErrorMessage != null && !studioErrorMessage.isBlank())
                <div role="alert" class="alert rounded-none border-x-0 border-t-0" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${studioErrorMessage}</section>
                </div>
            @endif

            <%-- 3-Panel Studio Workspace --%>
            <div class="flex-1 min-h-0 flex overflow-hidden">
                <%-- Left Navigation Sidebar --%>
                <aside class="w-60 shrink-0 border-r border-border bg-background flex flex-col overflow-y-auto p-3 space-y-5"
                       aria-label="${localizer.text("admin.branding.studio.nav.label")}">
                    <div class="space-y-1.5">
                        <p class="px-2 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                            ${localizer.localize("admin.branding.studio.nav.styles")}
                        </p>
                        <div role="tablist"
                             aria-orientation="vertical"
                             aria-label="${localizer.text("admin.branding.studio.nav.styles")}"
                             class="flex flex-col gap-1">
                            <button type="button"
                                    role="tab"
                                    id="studio-tab-colors"
                                    aria-controls="studio-panel-colors"
                                    aria-selected="true"
                                    data-studio-tab="colors"
                                    class="studio-nav-tab">
                                @template.tag.icon(name = "palette", className = "size-4 shrink-0")
                                <span>${localizer.localize("admin.branding.studio.tab.colors")}</span>
                            </button>
                            <button type="button"
                                    role="tab"
                                    id="studio-tab-fonts"
                                    aria-controls="studio-panel-fonts"
                                    aria-selected="false"
                                    data-studio-tab="fonts"
                                    class="studio-nav-tab">
                                @template.tag.icon(name = "type", className = "size-4 shrink-0")
                                <span>${localizer.localize("admin.branding.studio.tab.fonts")}</span>
                            </button>
                            <button type="button"
                                    role="tab"
                                    id="studio-tab-borders"
                                    aria-controls="studio-panel-borders"
                                    aria-selected="false"
                                    data-studio-tab="borders"
                                    class="studio-nav-tab">
                                @template.tag.icon(name = "square", className = "size-4 shrink-0")
                                <span>${localizer.localize("admin.branding.studio.tab.borders")}</span>
                            </button>
                            <button type="button"
                                    role="tab"
                                    id="studio-tab-widget"
                                    aria-controls="studio-panel-widget"
                                    aria-selected="false"
                                    data-studio-tab="widget"
                                    class="studio-nav-tab">
                                @template.tag.icon(name = "layout-template", className = "size-4 shrink-0")
                                <span>${localizer.localize("admin.branding.studio.tab.widget")}</span>
                            </button>
                            <button type="button"
                                    role="tab"
                                    id="studio-tab-page"
                                    aria-controls="studio-panel-page"
                                    aria-selected="false"
                                    data-studio-tab="page"
                                    class="studio-nav-tab">
                                @template.tag.icon(name = "image", className = "size-4 shrink-0")
                                <span>${localizer.localize("admin.branding.studio.tab.page")}</span>
                            </button>
                            <button type="button"
                                    role="tab"
                                    id="studio-tab-brand"
                                    aria-controls="studio-panel-brand"
                                    aria-selected="false"
                                    data-studio-tab="brand"
                                    class="studio-nav-tab">
                                @template.tag.icon(name = "file-text", className = "size-4 shrink-0")
                                <span>${localizer.localize("admin.branding.studio.tab.brand")}</span>
                            </button>
                        </div>
                    </div>

                    <div class="border-t border-border pt-4 space-y-1.5">
                        <p class="px-2 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                            ${localizer.localize("admin.branding.studio.nav.presets")}
                        </p>
                        <div class="flex flex-col gap-1" role="group" aria-label="${localizer.text("admin.branding.studio.nav.presets")}">
                            @for(BrandingThemePresets.ThemePreset preset : presets)
                                <button type="button"
                                        class="studio-preset-btn"
                                        data-studio-preset-id="${preset.id()}"
                                        aria-pressed="false"
                                        disabled="${readOnly}">
                                    <span class="studio-preset-dots" aria-hidden="true">
                                        <span class="studio-preset-dot" data-preset-dot="bg"></span>
                                        <span class="studio-preset-dot" data-preset-dot="primary"></span>
                                    </span>
                                    <span class="min-w-0 flex-1 text-left">
                                        <span class="block text-sm font-medium leading-tight truncate">${preset.name()}</span>
                                        <span class="block text-[11px] text-muted-foreground truncate">${preset.themeConfig().fonts().fontFamily().displayName()}</span>
                                    </span>
                                </button>
                            @endfor
                        </div>
                    </div>
                </aside>

                <%-- Center Live Preview Stage --%>
                <main class="flex-1 min-w-0 overflow-auto bg-muted/40 flex flex-col p-6"
                      aria-label="${localizer.text("admin.branding.preview.title")}">
                    <div class="studio-viewport-frame" data-studio-viewport-frame data-viewport="desktop">
                        <div class="wb-auth-page studio-preview-stage flex-1 flex flex-col justify-center px-6 py-10"
                             data-studio-stage
                             data-page-layout="${page.pageLayout().cssValue()}"
                             data-logo-position="${widget.logoPosition().cssValue()}"
                             data-header-align="${widget.headerTextAlignment().cssValue()}"
                             data-social-layout="${widget.socialButtonsLayout().cssValue()}">
                            <div class="wb-auth-shell w-full max-w-sm space-y-6">
                                <div class="wb-auth-brand flex items-center gap-2.5"
                                     data-studio-brand-row
                                     hidden="${widget.logoPosition() == LogoPosition.NONE}">
                                    <img data-studio-logo-img
                                         alt="${brandDisplayName}"
                                         class="wb-auth-logo w-auto max-w-[180px] object-contain"
                                         hidden>
                                    <span data-studio-logo-default class="inline-flex items-center justify-center shrink-0">
                                        @template.tag.icon(name = "logo", className = "wb-auth-logo w-auto shrink-0")
                                    </span>
                                    <span class="text-base font-semibold tracking-tight truncate" data-studio-brand-name>${brandDisplayName}</span>
                                </div>

                                @template.pages.admin.branding.studioPreviewScreens(
                                    localizer = localizer,
                                    brandDisplayName = brandDisplayName,
                                    branding = branding
                                )
                            </div>
                        </div>
                    </div>
                </main>

                <%-- Right Inspector Panel --%>
                <aside class="w-80 shrink-0 border-l border-border bg-background overflow-y-auto p-4 space-y-5"
                       aria-label="${localizer.text("admin.branding.studio.inspector.label")}">

                    <%-- 1. Colors Inspector --%>
                    <section id="studio-panel-colors"
                             role="tabpanel"
                             aria-labelledby="studio-tab-colors"
                             data-studio-inspector-panel="colors"
                             class="space-y-5">
                        <div class="space-y-0.5">
                            <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.branding.studio.tab.colors")}</h2>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.colors.description")}</p>
                        </div>

                        <div class="space-y-3">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.colors.group.buttons")}
                            </h3>
                            @template.pages.admin.branding.studioColorField(id = "color-primary-button", path = "colors.primaryButton", label = localizer.text("admin.branding.studio.color.primaryButton"), value = colors.primaryButton(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-primary-button-label", path = "colors.primaryButtonLabel", label = localizer.text("admin.branding.studio.color.primaryButtonLabel"), value = colors.primaryButtonLabel(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-secondary-button-border", path = "colors.secondaryButtonBorder", label = localizer.text("admin.branding.studio.color.secondaryButtonBorder"), value = colors.secondaryButtonBorder(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-secondary-button-label", path = "colors.secondaryButtonLabel", label = localizer.text("admin.branding.studio.color.secondaryButtonLabel"), value = colors.secondaryButtonLabel(), readOnly = readOnly)
                        </div>

                        <div class="space-y-3 border-t border-border pt-4">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.colors.group.focusLinks")}
                            </h3>
                            @template.pages.admin.branding.studioColorField(id = "color-base-focus", path = "colors.baseFocusColor", label = localizer.text("admin.branding.studio.color.baseFocusColor"), value = colors.baseFocusColor(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-base-hover", path = "colors.baseHoverColor", label = localizer.text("admin.branding.studio.color.baseHoverColor"), value = colors.baseHoverColor(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-links", path = "colors.linksColor", label = localizer.text("admin.branding.studio.color.linksColor"), value = colors.linksColor(), readOnly = readOnly)
                        </div>

                        <div class="space-y-3 border-t border-border pt-4">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.colors.group.typography")}
                            </h3>
                            @template.pages.admin.branding.studioColorField(id = "color-header-text", path = "colors.headerText", label = localizer.text("admin.branding.studio.color.headerText"), value = colors.headerText(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-body-text", path = "colors.bodyText", label = localizer.text("admin.branding.studio.color.bodyText"), value = colors.bodyText(), readOnly = readOnly)
                        </div>

                        <div class="space-y-3 border-t border-border pt-4">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.colors.group.widgetInputs")}
                            </h3>
                            @template.pages.admin.branding.studioColorField(id = "color-widget-bg", path = "colors.widgetBackground", label = localizer.text("admin.branding.studio.color.widgetBackground"), value = colors.widgetBackground(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-widget-border", path = "colors.widgetBorder", label = localizer.text("admin.branding.studio.color.widgetBorder"), value = colors.widgetBorder(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-input-labels", path = "colors.inputLabelsAndPlaceholders", label = localizer.text("admin.branding.studio.color.inputLabelsAndPlaceholders"), value = colors.inputLabelsAndPlaceholders(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-input-bg", path = "colors.inputBackground", label = localizer.text("admin.branding.studio.color.inputBackground"), value = colors.inputBackground(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-input-border", path = "colors.inputBorder", label = localizer.text("admin.branding.studio.color.inputBorder"), value = colors.inputBorder(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-input-text", path = "colors.inputText", label = localizer.text("admin.branding.studio.color.inputText"), value = colors.inputText(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-icons", path = "colors.icons", label = localizer.text("admin.branding.studio.color.icons"), value = colors.icons(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-readonly-bg", path = "colors.readOnlyBackground", label = localizer.text("admin.branding.studio.color.readOnlyBackground"), value = colors.readOnlyBackground(), readOnly = readOnly)
                        </div>

                        <div class="space-y-3 border-t border-border pt-4">
                            <div class="flex items-center justify-between gap-2">
                                <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    ${localizer.localize("admin.branding.studio.colors.group.status")}
                                </h3>
                                <div class="inline-flex items-center rounded-md bg-muted p-0.5 gap-0.5"
                                     role="group"
                                     aria-label="${localizer.text("admin.branding.studio.colors.alertPreview.label")}">
                                    <button type="button"
                                            class="segmented-pill px-1.5 py-0.5 text-[11px]"
                                            data-studio-alert-preview="none"
                                            data-active="true"
                                            aria-pressed="true">
                                        ${localizer.localize("admin.branding.studio.colors.alertPreview.none")}
                                    </button>
                                    <button type="button"
                                            class="segmented-pill px-1.5 py-0.5 text-[11px]"
                                            data-studio-alert-preview="error"
                                            data-active="false"
                                            aria-pressed="false">
                                        ${localizer.localize("admin.branding.studio.color.error")}
                                    </button>
                                    <button type="button"
                                            class="segmented-pill px-1.5 py-0.5 text-[11px]"
                                            data-studio-alert-preview="success"
                                            data-active="false"
                                            aria-pressed="false">
                                        ${localizer.localize("admin.branding.studio.color.success")}
                                    </button>
                                </div>
                            </div>
                            @template.pages.admin.branding.studioColorField(id = "color-error", path = "colors.error", label = localizer.text("admin.branding.studio.color.error"), value = colors.error(), readOnly = readOnly)
                            @template.pages.admin.branding.studioColorField(id = "color-success", path = "colors.success", label = localizer.text("admin.branding.studio.color.success"), value = colors.success(), readOnly = readOnly)
                        </div>

                        <div class="space-y-3 border-t border-border pt-4">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.colors.group.page")}
                            </h3>
                            @template.pages.admin.branding.studioColorField(id = "color-page-bg", path = "colors.pageBackground", label = localizer.text("admin.branding.studio.color.pageBackground"), value = colors.pageBackground(), readOnly = readOnly)
                        </div>
                    </section>

                    <%-- 2. Fonts Inspector --%>
                    <section id="studio-panel-fonts"
                             role="tabpanel"
                             aria-labelledby="studio-tab-fonts"
                             data-studio-inspector-panel="fonts"
                             class="space-y-5"
                             hidden>
                        <div class="space-y-0.5">
                            <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.branding.studio.tab.fonts")}</h2>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.fonts.description")}</p>
                        </div>

                        <div class="space-y-2">
                            <label for="studio-font-family" class="label text-xs text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.fonts.family")}
                            </label>
                            <select id="studio-font-family"
                                    class="select w-full"
                                    data-studio-field="fonts.fontFamily"
                                    disabled="${readOnly}">
                                @for(BrandingFontFamily family : fonts)
                                    <option value="${family.name()}" selected="${family == fontCfg.fontFamily()}">${family.displayName()}</option>
                                @endfor
                            </select>
                        </div>

                        <div class="space-y-2 border-t border-border pt-4">
                            <div class="flex items-center justify-between gap-2">
                                <label for="studio-ref-text-size" class="label text-xs text-muted-foreground">
                                    ${localizer.localize("admin.branding.studio.fonts.referenceSize")}
                                </label>
                                <output for="studio-ref-text-size"
                                        class="text-xs font-mono tabular-nums text-foreground"
                                        data-studio-readout="fonts.referenceTextSizePx">${fontCfg.referenceTextSizePx()}px</output>
                            </div>
                            <input id="studio-ref-text-size"
                                   type="range"
                                   class="input w-full"
                                   min="${BrandingThemeConfig.MIN_REFERENCE_TEXT_SIZE_PX}"
                                   max="${BrandingThemeConfig.MAX_REFERENCE_TEXT_SIZE_PX}"
                                   step="1"
                                   value="${fontCfg.referenceTextSizePx()}"
                                   data-studio-range="fonts.referenceTextSizePx"
                                   data-unit="px"
                                   disabled="${readOnly}">
                        </div>

                        <div class="space-y-3 border-t border-border pt-4">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.fonts.scaleGroup")}
                            </h3>

                            <%-- Title --%>
                            <div class="flex items-center justify-between gap-2">
                                <label for="studio-font-title-pct" class="text-xs font-medium text-foreground flex-1 truncate">
                                    ${localizer.localize("admin.branding.studio.fonts.title")}
                                </label>
                                <button type="button"
                                        class="btn studio-bold-toggle shrink-0"
                                        data-variant="${Boolean.TRUE.equals(fontCfg.titleBold()) ? "primary" : "outline"}"
                                        data-size="icon-sm"
                                        data-studio-bold="fonts.titleBold"
                                        aria-pressed="${Boolean.TRUE.equals(fontCfg.titleBold()) ? "true" : "false"}"
                                        aria-label="${localizer.text("admin.branding.studio.fonts.boldToggle", localizer.text("admin.branding.studio.fonts.title"))}"
                                        disabled="${readOnly}">
                                    <span class="font-bold text-xs">B</span>
                                </button>
                                <div class="flex items-center gap-1 w-20 shrink-0">
                                    <input id="studio-font-title-pct"
                                           type="number"
                                           class="input w-full font-mono text-xs tabular-nums text-right"
                                           min="${BrandingThemeConfig.MIN_TITLE_SIZE_PCT}"
                                           max="${BrandingThemeConfig.MAX_TITLE_SIZE_PCT}"
                                           value="${fontCfg.titleSizePct()}"
                                           data-studio-number="fonts.titleSizePct"
                                           readonly="${readOnly}">
                                    <span class="text-xs text-muted-foreground">%</span>
                                </div>
                            </div>

                            <%-- Subtitle --%>
                            <div class="flex items-center justify-between gap-2">
                                <label for="studio-font-subtitle-pct" class="text-xs font-medium text-foreground flex-1 truncate">
                                    ${localizer.localize("admin.branding.studio.fonts.subtitle")}
                                </label>
                                <button type="button"
                                        class="btn studio-bold-toggle shrink-0"
                                        data-variant="${Boolean.TRUE.equals(fontCfg.subtitleBold()) ? "primary" : "outline"}"
                                        data-size="icon-sm"
                                        data-studio-bold="fonts.subtitleBold"
                                        aria-pressed="${Boolean.TRUE.equals(fontCfg.subtitleBold()) ? "true" : "false"}"
                                        aria-label="${localizer.text("admin.branding.studio.fonts.boldToggle", localizer.text("admin.branding.studio.fonts.subtitle"))}"
                                        disabled="${readOnly}">
                                    <span class="font-bold text-xs">B</span>
                                </button>
                                <div class="flex items-center gap-1 w-20 shrink-0">
                                    <input id="studio-font-subtitle-pct"
                                           type="number"
                                           class="input w-full font-mono text-xs tabular-nums text-right"
                                           min="${BrandingThemeConfig.MIN_SUBTITLE_SIZE_PCT}"
                                           max="${BrandingThemeConfig.MAX_SUBTITLE_SIZE_PCT}"
                                           value="${fontCfg.subtitleSizePct()}"
                                           data-studio-number="fonts.subtitleSizePct"
                                           readonly="${readOnly}">
                                    <span class="text-xs text-muted-foreground">%</span>
                                </div>
                            </div>

                            <%-- Body text --%>
                            <div class="flex items-center justify-between gap-2">
                                <label for="studio-font-body-pct" class="text-xs font-medium text-foreground flex-1 truncate">
                                    ${localizer.localize("admin.branding.studio.fonts.body")}
                                </label>
                                <button type="button"
                                        class="btn studio-bold-toggle shrink-0"
                                        data-variant="${Boolean.TRUE.equals(fontCfg.bodyBold()) ? "primary" : "outline"}"
                                        data-size="icon-sm"
                                        data-studio-bold="fonts.bodyBold"
                                        aria-pressed="${Boolean.TRUE.equals(fontCfg.bodyBold()) ? "true" : "false"}"
                                        aria-label="${localizer.text("admin.branding.studio.fonts.boldToggle", localizer.text("admin.branding.studio.fonts.body"))}"
                                        disabled="${readOnly}">
                                    <span class="font-bold text-xs">B</span>
                                </button>
                                <div class="flex items-center gap-1 w-20 shrink-0">
                                    <input id="studio-font-body-pct"
                                           type="number"
                                           class="input w-full font-mono text-xs tabular-nums text-right"
                                           min="${BrandingThemeConfig.MIN_TEXT_SIZE_PCT}"
                                           max="${BrandingThemeConfig.MAX_TEXT_SIZE_PCT}"
                                           value="${fontCfg.bodySizePct()}"
                                           data-studio-number="fonts.bodySizePct"
                                           readonly="${readOnly}">
                                    <span class="text-xs text-muted-foreground">%</span>
                                </div>
                            </div>

                            <%-- Buttons text --%>
                            <div class="flex items-center justify-between gap-2">
                                <label for="studio-font-buttons-pct" class="text-xs font-medium text-foreground flex-1 truncate">
                                    ${localizer.localize("admin.branding.studio.fonts.buttons")}
                                </label>
                                <button type="button"
                                        class="btn studio-bold-toggle shrink-0"
                                        data-variant="${Boolean.TRUE.equals(fontCfg.buttonsBold()) ? "primary" : "outline"}"
                                        data-size="icon-sm"
                                        data-studio-bold="fonts.buttonsBold"
                                        aria-pressed="${Boolean.TRUE.equals(fontCfg.buttonsBold()) ? "true" : "false"}"
                                        aria-label="${localizer.text("admin.branding.studio.fonts.boldToggle", localizer.text("admin.branding.studio.fonts.buttons"))}"
                                        disabled="${readOnly}">
                                    <span class="font-bold text-xs">B</span>
                                </button>
                                <div class="flex items-center gap-1 w-20 shrink-0">
                                    <input id="studio-font-buttons-pct"
                                           type="number"
                                           class="input w-full font-mono text-xs tabular-nums text-right"
                                           min="${BrandingThemeConfig.MIN_TEXT_SIZE_PCT}"
                                           max="${BrandingThemeConfig.MAX_TEXT_SIZE_PCT}"
                                           value="${fontCfg.buttonsSizePct()}"
                                           data-studio-number="fonts.buttonsSizePct"
                                           readonly="${readOnly}">
                                    <span class="text-xs text-muted-foreground">%</span>
                                </div>
                            </div>

                            <%-- Input labels --%>
                            <div class="flex items-center justify-between gap-2">
                                <label for="studio-font-labels-pct" class="text-xs font-medium text-foreground flex-1 truncate">
                                    ${localizer.localize("admin.branding.studio.fonts.inputLabels")}
                                </label>
                                <button type="button"
                                        class="btn studio-bold-toggle shrink-0"
                                        data-variant="${Boolean.TRUE.equals(fontCfg.inputLabelsBold()) ? "primary" : "outline"}"
                                        data-size="icon-sm"
                                        data-studio-bold="fonts.inputLabelsBold"
                                        aria-pressed="${Boolean.TRUE.equals(fontCfg.inputLabelsBold()) ? "true" : "false"}"
                                        aria-label="${localizer.text("admin.branding.studio.fonts.boldToggle", localizer.text("admin.branding.studio.fonts.inputLabels"))}"
                                        disabled="${readOnly}">
                                    <span class="font-bold text-xs">B</span>
                                </button>
                                <div class="flex items-center gap-1 w-20 shrink-0">
                                    <input id="studio-font-labels-pct"
                                           type="number"
                                           class="input w-full font-mono text-xs tabular-nums text-right"
                                           min="${BrandingThemeConfig.MIN_TEXT_SIZE_PCT}"
                                           max="${BrandingThemeConfig.MAX_TEXT_SIZE_PCT}"
                                           value="${fontCfg.inputLabelsSizePct()}"
                                           data-studio-number="fonts.inputLabelsSizePct"
                                           readonly="${readOnly}">
                                    <span class="text-xs text-muted-foreground">%</span>
                                </div>
                            </div>

                            <%-- Links --%>
                            <div class="flex items-center justify-between gap-2">
                                <label for="studio-font-links-pct" class="text-xs font-medium text-foreground flex-1 truncate">
                                    ${localizer.localize("admin.branding.studio.fonts.links")}
                                </label>
                                <button type="button"
                                        class="btn studio-bold-toggle shrink-0"
                                        data-variant="${Boolean.TRUE.equals(fontCfg.linksBold()) ? "primary" : "outline"}"
                                        data-size="icon-sm"
                                        data-studio-bold="fonts.linksBold"
                                        aria-pressed="${Boolean.TRUE.equals(fontCfg.linksBold()) ? "true" : "false"}"
                                        aria-label="${localizer.text("admin.branding.studio.fonts.boldToggle", localizer.text("admin.branding.studio.fonts.links"))}"
                                        disabled="${readOnly}">
                                    <span class="font-bold text-xs">B</span>
                                </button>
                                <div class="flex items-center gap-1 w-20 shrink-0">
                                    <input id="studio-font-links-pct"
                                           type="number"
                                           class="input w-full font-mono text-xs tabular-nums text-right"
                                           min="${BrandingThemeConfig.MIN_TEXT_SIZE_PCT}"
                                           max="${BrandingThemeConfig.MAX_TEXT_SIZE_PCT}"
                                           value="${fontCfg.linksSizePct()}"
                                           data-studio-number="fonts.linksSizePct"
                                           readonly="${readOnly}">
                                    <span class="text-xs text-muted-foreground">%</span>
                                </div>
                            </div>
                        </div>

                        <div class="space-y-2 border-t border-border pt-4">
                            <label for="studio-links-style" class="label text-xs text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.fonts.linksStyle")}
                            </label>
                            <select id="studio-links-style"
                                    class="select w-full"
                                    data-studio-field="fonts.linksStyle"
                                    disabled="${readOnly}">
                                <option value="NORMAL" selected="${fontCfg.linksStyle() == LinkStyle.NORMAL}">
                                    ${localizer.localize("admin.branding.studio.fonts.linksStyle.normal")}
                                </option>
                                <option value="UNDERLINED" selected="${fontCfg.linksStyle() == LinkStyle.UNDERLINED}">
                                    ${localizer.localize("admin.branding.studio.fonts.linksStyle.underlined")}
                                </option>
                            </select>
                        </div>
                    </section>

                    <%-- 3. Borders Inspector --%>
                    <section id="studio-panel-borders"
                             role="tabpanel"
                             aria-labelledby="studio-tab-borders"
                             data-studio-inspector-panel="borders"
                             class="space-y-5"
                             hidden>
                        <div class="space-y-0.5">
                            <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.branding.studio.tab.borders")}</h2>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.borders.description")}</p>
                        </div>

                        <%-- Buttons --%>
                        <div class="space-y-3">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.borders.group.buttons")}
                            </h3>
                            <div class="space-y-2">
                                <div class="flex items-center justify-between gap-2">
                                    <label for="studio-btn-border-weight" class="label text-xs text-muted-foreground">
                                        ${localizer.localize("admin.branding.studio.borders.buttonWeight")}
                                    </label>
                                    <output for="studio-btn-border-weight"
                                            class="text-xs font-mono tabular-nums text-foreground"
                                            data-studio-readout="borders.buttonBorderWeightPx">${borders.buttonBorderWeightPx()}px</output>
                                </div>
                                <input id="studio-btn-border-weight"
                                       type="range"
                                       class="input w-full"
                                       min="${BrandingThemeConfig.MIN_BORDER_WEIGHT_PX}"
                                       max="${BrandingThemeConfig.MAX_BORDER_WEIGHT_PX}"
                                       step="1"
                                       value="${borders.buttonBorderWeightPx()}"
                                       data-studio-range="borders.buttonBorderWeightPx"
                                       data-unit="px"
                                       disabled="${readOnly}">
                            </div>

                            <div class="space-y-1.5">
                                <span class="label text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.borders.buttonsStyle")}</span>
                                <div class="grid grid-cols-3 gap-1 rounded-lg bg-muted p-1" role="group" aria-label="${localizer.text("admin.branding.studio.borders.buttonsStyle")}">
                                    <button type="button" class="segmented-pill justify-center" data-studio-segment="borders.buttonsStyle" data-value="SHARP" data-active="${borders.buttonsStyle() == ShapeStyle.SHARP ? "true" : "false"}" aria-pressed="${borders.buttonsStyle() == ShapeStyle.SHARP ? "true" : "false"}" disabled="${readOnly}">
                                        ${localizer.localize("admin.branding.studio.shape.sharp")}
                                    </button>
                                    <button type="button" class="segmented-pill justify-center" data-studio-segment="borders.buttonsStyle" data-value="ROUNDED" data-active="${borders.buttonsStyle() == ShapeStyle.ROUNDED ? "true" : "false"}" aria-pressed="${borders.buttonsStyle() == ShapeStyle.ROUNDED ? "true" : "false"}" disabled="${readOnly}">
                                        ${localizer.localize("admin.branding.studio.shape.rounded")}
                                    </button>
                                    <button type="button" class="segmented-pill justify-center" data-studio-segment="borders.buttonsStyle" data-value="PILL" data-active="${borders.buttonsStyle() == ShapeStyle.PILL ? "true" : "false"}" aria-pressed="${borders.buttonsStyle() == ShapeStyle.PILL ? "true" : "false"}" disabled="${readOnly}">
                                        ${localizer.localize("admin.branding.studio.shape.pill")}
                                    </button>
                                </div>
                            </div>

                            <div class="space-y-2">
                                <div class="flex items-center justify-between gap-2">
                                    <label for="studio-btn-border-radius" class="label text-xs text-muted-foreground">
                                        ${localizer.localize("admin.branding.studio.borders.buttonRadius")}
                                    </label>
                                    <output for="studio-btn-border-radius"
                                            class="text-xs font-mono tabular-nums text-foreground"
                                            data-studio-readout="borders.buttonBorderRadiusPx">${borders.buttonBorderRadiusPx()}px</output>
                                </div>
                                <input id="studio-btn-border-radius"
                                       type="range"
                                       class="input w-full"
                                       min="${BrandingThemeConfig.MIN_BORDER_RADIUS_PX}"
                                       max="${BrandingThemeConfig.MAX_BORDER_RADIUS_PX}"
                                       step="1"
                                       value="${borders.buttonBorderRadiusPx()}"
                                       data-studio-range="borders.buttonBorderRadiusPx"
                                       data-unit="px"
                                       disabled="${readOnly}">
                            </div>
                        </div>

                        <%-- Inputs --%>
                        <div class="space-y-3 border-t border-border pt-4">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.borders.group.inputs")}
                            </h3>
                            <div class="space-y-2">
                                <div class="flex items-center justify-between gap-2">
                                    <label for="studio-input-border-weight" class="label text-xs text-muted-foreground">
                                        ${localizer.localize("admin.branding.studio.borders.inputWeight")}
                                    </label>
                                    <output for="studio-input-border-weight"
                                            class="text-xs font-mono tabular-nums text-foreground"
                                            data-studio-readout="borders.inputBorderWeightPx">${borders.inputBorderWeightPx()}px</output>
                                </div>
                                <input id="studio-input-border-weight"
                                       type="range"
                                       class="input w-full"
                                       min="${BrandingThemeConfig.MIN_BORDER_WEIGHT_PX}"
                                       max="${BrandingThemeConfig.MAX_BORDER_WEIGHT_PX}"
                                       step="1"
                                       value="${borders.inputBorderWeightPx()}"
                                       data-studio-range="borders.inputBorderWeightPx"
                                       data-unit="px"
                                       disabled="${readOnly}">
                            </div>

                            <div class="space-y-1.5">
                                <span class="label text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.borders.inputsStyle")}</span>
                                <div class="grid grid-cols-3 gap-1 rounded-lg bg-muted p-1" role="group" aria-label="${localizer.text("admin.branding.studio.borders.inputsStyle")}">
                                    <button type="button" class="segmented-pill justify-center" data-studio-segment="borders.inputsStyle" data-value="SHARP" data-active="${borders.inputsStyle() == ShapeStyle.SHARP ? "true" : "false"}" aria-pressed="${borders.inputsStyle() == ShapeStyle.SHARP ? "true" : "false"}" disabled="${readOnly}">
                                        ${localizer.localize("admin.branding.studio.shape.sharp")}
                                    </button>
                                    <button type="button" class="segmented-pill justify-center" data-studio-segment="borders.inputsStyle" data-value="ROUNDED" data-active="${borders.inputsStyle() == ShapeStyle.ROUNDED ? "true" : "false"}" aria-pressed="${borders.inputsStyle() == ShapeStyle.ROUNDED ? "true" : "false"}" disabled="${readOnly}">
                                        ${localizer.localize("admin.branding.studio.shape.rounded")}
                                    </button>
                                    <button type="button" class="segmented-pill justify-center" data-studio-segment="borders.inputsStyle" data-value="PILL" data-active="${borders.inputsStyle() == ShapeStyle.PILL ? "true" : "false"}" aria-pressed="${borders.inputsStyle() == ShapeStyle.PILL ? "true" : "false"}" disabled="${readOnly}">
                                        ${localizer.localize("admin.branding.studio.shape.pill")}
                                    </button>
                                </div>
                            </div>

                            <div class="space-y-2">
                                <div class="flex items-center justify-between gap-2">
                                    <label for="studio-input-border-radius" class="label text-xs text-muted-foreground">
                                        ${localizer.localize("admin.branding.studio.borders.inputRadius")}
                                    </label>
                                    <output for="studio-input-border-radius"
                                            class="text-xs font-mono tabular-nums text-foreground"
                                            data-studio-readout="borders.inputBorderRadiusPx">${borders.inputBorderRadiusPx()}px</output>
                                </div>
                                <input id="studio-input-border-radius"
                                       type="range"
                                       class="input w-full"
                                       min="${BrandingThemeConfig.MIN_BORDER_RADIUS_PX}"
                                       max="${BrandingThemeConfig.MAX_BORDER_RADIUS_PX}"
                                       step="1"
                                       value="${borders.inputBorderRadiusPx()}"
                                       data-studio-range="borders.inputBorderRadiusPx"
                                       data-unit="px"
                                       disabled="${readOnly}">
                            </div>
                        </div>

                        <%-- Widget --%>
                        <div class="space-y-3 border-t border-border pt-4">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.borders.group.widget")}
                            </h3>
                            <div class="space-y-2">
                                <div class="flex items-center justify-between gap-2">
                                    <label for="studio-widget-radius" class="label text-xs text-muted-foreground">
                                        ${localizer.localize("admin.branding.studio.borders.widgetRadius")}
                                    </label>
                                    <output for="studio-widget-radius"
                                            class="text-xs font-mono tabular-nums text-foreground"
                                            data-studio-readout="borders.widgetCornerRadiusPx">${borders.widgetCornerRadiusPx()}px</output>
                                </div>
                                <input id="studio-widget-radius"
                                       type="range"
                                       class="input w-full"
                                       min="${BrandingThemeConfig.MIN_BORDER_RADIUS_PX}"
                                       max="${BrandingThemeConfig.MAX_BORDER_RADIUS_PX}"
                                       step="1"
                                       value="${borders.widgetCornerRadiusPx()}"
                                       data-studio-range="borders.widgetCornerRadiusPx"
                                       data-unit="px"
                                       disabled="${readOnly}">
                            </div>

                            <div class="space-y-2">
                                <div class="flex items-center justify-between gap-2">
                                    <label for="studio-widget-border-weight" class="label text-xs text-muted-foreground">
                                        ${localizer.localize("admin.branding.studio.borders.widgetWeight")}
                                    </label>
                                    <output for="studio-widget-border-weight"
                                            class="text-xs font-mono tabular-nums text-foreground"
                                            data-studio-readout="borders.widgetBorderWeightPx">${borders.widgetBorderWeightPx()}px</output>
                                </div>
                                <input id="studio-widget-border-weight"
                                       type="range"
                                       class="input w-full"
                                       min="${BrandingThemeConfig.MIN_BORDER_WEIGHT_PX}"
                                       max="${BrandingThemeConfig.MAX_BORDER_WEIGHT_PX}"
                                       step="1"
                                       value="${borders.widgetBorderWeightPx()}"
                                       data-studio-range="borders.widgetBorderWeightPx"
                                       data-unit="px"
                                       disabled="${readOnly}">
                            </div>

                            <label for="studio-widget-shadow" class="flex items-center justify-between gap-3 rounded-lg border border-border px-3 py-2.5">
                                <span class="text-xs font-medium text-foreground">${localizer.localize("admin.branding.studio.borders.showShadow")}</span>
                                <input id="studio-widget-shadow"
                                       type="checkbox"
                                       role="switch"
                                       class="input"
                                       checked="${Boolean.TRUE.equals(borders.showWidgetShadow())}"
                                       data-studio-checkbox="borders.showWidgetShadow"
                                       disabled="${readOnly}">
                            </label>
                        </div>
                    </section>

                    <%-- 4. Widget Inspector --%>
                    <section id="studio-panel-widget"
                             role="tabpanel"
                             aria-labelledby="studio-tab-widget"
                             data-studio-inspector-panel="widget"
                             class="space-y-5"
                             hidden>
                        <div class="space-y-0.5">
                            <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.branding.studio.tab.widget")}</h2>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.widget.description")}</p>
                        </div>

                        <div class="space-y-1.5">
                            <span class="label text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.widget.logoPosition")}</span>
                            <div class="grid grid-cols-4 gap-1 rounded-lg bg-muted p-1" role="group" aria-label="${localizer.text("admin.branding.studio.widget.logoPosition")}">
                                <button type="button" class="segmented-pill justify-center px-1.5" data-studio-segment="widget.logoPosition" data-value="LEFT" data-active="${widget.logoPosition() == LogoPosition.LEFT ? "true" : "false"}" aria-pressed="${widget.logoPosition() == LogoPosition.LEFT ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.align.left")}
                                </button>
                                <button type="button" class="segmented-pill justify-center px-1.5" data-studio-segment="widget.logoPosition" data-value="CENTER" data-active="${widget.logoPosition() == LogoPosition.CENTER ? "true" : "false"}" aria-pressed="${widget.logoPosition() == LogoPosition.CENTER ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.align.center")}
                                </button>
                                <button type="button" class="segmented-pill justify-center px-1.5" data-studio-segment="widget.logoPosition" data-value="RIGHT" data-active="${widget.logoPosition() == LogoPosition.RIGHT ? "true" : "false"}" aria-pressed="${widget.logoPosition() == LogoPosition.RIGHT ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.align.right")}
                                </button>
                                <button type="button" class="segmented-pill justify-center px-1.5" data-studio-segment="widget.logoPosition" data-value="NONE" data-active="${widget.logoPosition() == LogoPosition.NONE ? "true" : "false"}" aria-pressed="${widget.logoPosition() == LogoPosition.NONE ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.align.hidden")}
                                </button>
                            </div>
                        </div>

                        <div class="space-y-1.5">
                            <label for="studio-widget-logo-url" class="label text-xs text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.widget.logoUrl")}
                            </label>
                            <input id="studio-widget-logo-url"
                                   type="text"
                                   class="input w-full font-mono text-xs"
                                   value="${widget.logoUrl() != null ? widget.logoUrl() : ""}"
                                   placeholder="https://cdn.example.com/logo.svg"
                                   data-studio-text="widget.logoUrl"
                                   autocomplete="off"
                                   readonly="${readOnly}">
                            <p class="text-[11px] text-muted-foreground">${localizer.localize("admin.branding.field.assetUrlHelp")}</p>
                        </div>

                        <div class="space-y-2">
                            <div class="flex items-center justify-between gap-2">
                                <label for="studio-widget-logo-height" class="label text-xs text-muted-foreground">
                                    ${localizer.localize("admin.branding.studio.widget.logoHeight")}
                                </label>
                                <output for="studio-widget-logo-height"
                                        class="text-xs font-mono tabular-nums text-foreground"
                                        data-studio-readout="widget.logoHeightPx">${widget.logoHeightPx()}px</output>
                            </div>
                            <input id="studio-widget-logo-height"
                                   type="range"
                                   class="input w-full"
                                   min="${BrandingThemeConfig.MIN_LOGO_HEIGHT_PX}"
                                   max="${BrandingThemeConfig.MAX_LOGO_HEIGHT_PX}"
                                   step="2"
                                   value="${widget.logoHeightPx()}"
                                   data-studio-range="widget.logoHeightPx"
                                   data-unit="px"
                                   disabled="${readOnly}">
                        </div>

                        <div class="space-y-1.5 border-t border-border pt-4">
                            <span class="label text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.widget.headerAlign")}</span>
                            <div class="grid grid-cols-3 gap-1 rounded-lg bg-muted p-1" role="group" aria-label="${localizer.text("admin.branding.studio.widget.headerAlign")}">
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="widget.headerTextAlignment" data-value="LEFT" data-active="${widget.headerTextAlignment() == TextAlignment.LEFT ? "true" : "false"}" aria-pressed="${widget.headerTextAlignment() == TextAlignment.LEFT ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.align.left")}
                                </button>
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="widget.headerTextAlignment" data-value="CENTER" data-active="${widget.headerTextAlignment() == TextAlignment.CENTER ? "true" : "false"}" aria-pressed="${widget.headerTextAlignment() == TextAlignment.CENTER ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.align.center")}
                                </button>
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="widget.headerTextAlignment" data-value="RIGHT" data-active="${widget.headerTextAlignment() == TextAlignment.RIGHT ? "true" : "false"}" aria-pressed="${widget.headerTextAlignment() == TextAlignment.RIGHT ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.align.right")}
                                </button>
                            </div>
                        </div>

                        <div class="space-y-1.5">
                            <span class="label text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.widget.socialLayout")}</span>
                            <div class="grid grid-cols-2 gap-1 rounded-lg bg-muted p-1" role="group" aria-label="${localizer.text("admin.branding.studio.widget.socialLayout")}">
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="widget.socialButtonsLayout" data-value="TOP" data-active="${widget.socialButtonsLayout() == SocialButtonsLayout.TOP ? "true" : "false"}" aria-pressed="${widget.socialButtonsLayout() == SocialButtonsLayout.TOP ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.social.top")}
                                </button>
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="widget.socialButtonsLayout" data-value="BOTTOM" data-active="${widget.socialButtonsLayout() == SocialButtonsLayout.BOTTOM ? "true" : "false"}" aria-pressed="${widget.socialButtonsLayout() == SocialButtonsLayout.BOTTOM ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.social.bottom")}
                                </button>
                            </div>
                        </div>

                        <div class="space-y-1.5 border-t border-border pt-4">
                            <span class="label text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.widget.captchaTheme")}</span>
                            <div class="grid grid-cols-3 gap-1 rounded-lg bg-muted p-1" role="group" aria-label="${localizer.text("admin.branding.studio.widget.captchaTheme")}">
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="widget.captchaWidgetTheme" data-value="AUTO" data-active="${widget.captchaWidgetTheme() == null || widget.captchaWidgetTheme() == CaptchaWidgetTheme.AUTO ? "true" : "false"}" aria-pressed="${widget.captchaWidgetTheme() == null || widget.captchaWidgetTheme() == CaptchaWidgetTheme.AUTO ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.captchaTheme.auto")}
                                </button>
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="widget.captchaWidgetTheme" data-value="LIGHT" data-active="${widget.captchaWidgetTheme() == CaptchaWidgetTheme.LIGHT ? "true" : "false"}" aria-pressed="${widget.captchaWidgetTheme() == CaptchaWidgetTheme.LIGHT ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.captchaTheme.light")}
                                </button>
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="widget.captchaWidgetTheme" data-value="DARK" data-active="${widget.captchaWidgetTheme() == CaptchaWidgetTheme.DARK ? "true" : "false"}" aria-pressed="${widget.captchaWidgetTheme() == CaptchaWidgetTheme.DARK ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.captchaTheme.dark")}
                                </button>
                            </div>
                            <p class="text-[11px] text-muted-foreground">${localizer.localize("admin.branding.studio.widget.captchaThemeHelp")}</p>
                        </div>
                    </section>

                    <%-- 5. Page Inspector --%>
                    <section id="studio-panel-page"
                             role="tabpanel"
                             aria-labelledby="studio-tab-page"
                             data-studio-inspector-panel="page"
                             class="space-y-5"
                             hidden>
                        <div class="space-y-0.5">
                            <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.branding.studio.tab.page")}</h2>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.page.description")}</p>
                        </div>

                        <div class="space-y-1.5">
                            <label for="studio-page-favicon-url" class="label text-xs text-muted-foreground">
                                ${localizer.localize("admin.branding.field.faviconUrl")}
                            </label>
                            <input id="studio-page-favicon-url"
                                   type="text"
                                   class="input w-full font-mono text-xs"
                                   value="${page.faviconUrl() != null ? page.faviconUrl() : ""}"
                                   placeholder="https://cdn.example.com/favicon.ico"
                                   data-studio-text="page.faviconUrl"
                                   autocomplete="off"
                                   readonly="${readOnly}">
                            <p class="text-[11px] text-muted-foreground">${localizer.localize("admin.branding.field.assetUrlHelp")}</p>
                        </div>

                        <div class="space-y-1.5 border-t border-border pt-4">
                            <span class="label text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.page.layout")}</span>
                            <div class="grid grid-cols-3 gap-1 rounded-lg bg-muted p-1" role="group" aria-label="${localizer.text("admin.branding.studio.page.layout")}">
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="page.pageLayout" data-value="LEFT" data-active="${page.pageLayout() == PageLayout.LEFT ? "true" : "false"}" aria-pressed="${page.pageLayout() == PageLayout.LEFT ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.layout.left")}
                                </button>
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="page.pageLayout" data-value="CENTER" data-active="${page.pageLayout() == PageLayout.CENTER ? "true" : "false"}" aria-pressed="${page.pageLayout() == PageLayout.CENTER ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.layout.center")}
                                </button>
                                <button type="button" class="segmented-pill justify-center" data-studio-segment="page.pageLayout" data-value="RIGHT" data-active="${page.pageLayout() == PageLayout.RIGHT ? "true" : "false"}" aria-pressed="${page.pageLayout() == PageLayout.RIGHT ? "true" : "false"}" disabled="${readOnly}">
                                    ${localizer.localize("admin.branding.studio.layout.right")}
                                </button>
                            </div>
                        </div>

                        <div class="space-y-3 border-t border-border pt-4">
                            @template.pages.admin.branding.studioColorField(id = "page-bg-color", path = "page.backgroundColor", label = localizer.text("admin.branding.studio.color.pageBackground"), value = page.backgroundColor(), readOnly = readOnly)
                        </div>

                        <div class="space-y-1.5 border-t border-border pt-4">
                            <label for="studio-page-bg-image-url" class="label text-xs text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.page.bgImageUrl")}
                            </label>
                            <input id="studio-page-bg-image-url"
                                   type="text"
                                   class="input w-full font-mono text-xs"
                                   value="${page.backgroundImageUrl() != null ? page.backgroundImageUrl() : ""}"
                                   placeholder="https://cdn.example.com/background.jpg"
                                   data-studio-text="page.backgroundImageUrl"
                                   autocomplete="off"
                                   readonly="${readOnly}">
                            <p class="text-[11px] text-muted-foreground">${localizer.localize("admin.branding.studio.page.bgImageHelp")}</p>
                        </div>
                    </section>

                    <%-- 6. Brand & Legal Inspector --%>
                    <section id="studio-panel-brand"
                             role="tabpanel"
                             aria-labelledby="studio-tab-brand"
                             data-studio-inspector-panel="brand"
                             class="space-y-5"
                             hidden>
                        <div class="space-y-0.5">
                            <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.branding.studio.tab.brand")}</h2>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.studio.brand.description")}</p>
                        </div>

                        <div class="space-y-3">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.studio.brand.group.identity")}
                            </h3>
                            <div class="space-y-1.5">
                                <label for="studio-brand-display-name" class="label text-xs text-muted-foreground">
                                    ${localizer.localize("admin.branding.field.displayName")}
                                </label>
                                <input id="studio-brand-display-name"
                                       type="text"
                                       maxlength="${RealmBranding.MAX_DISPLAY_NAME_LENGTH}"
                                       class="input w-full"
                                       value="${branding != null && branding.displayName() != null ? branding.displayName() : ""}"
                                       placeholder="${realmFallbackDisplayName}"
                                       data-studio-brand-field="displayName"
                                       autocomplete="off"
                                       readonly="${readOnly}">
                            </div>
                            <div class="space-y-1.5">
                                <label for="studio-brand-footer-text" class="label text-xs text-muted-foreground">
                                    ${localizer.localize("admin.branding.field.footerText")}
                                </label>
                                <input id="studio-brand-footer-text"
                                       type="text"
                                       maxlength="${RealmBranding.MAX_FOOTER_TEXT_LENGTH}"
                                       class="input w-full"
                                       value="${branding != null && branding.footerText() != null ? branding.footerText() : ""}"
                                       placeholder="${localizer.text("admin.branding.field.footerTextPlaceholder")}"
                                       data-studio-brand-field="footerText"
                                       autocomplete="off"
                                       readonly="${readOnly}">
                            </div>
                        </div>

                        <div class="space-y-3 border-t border-border pt-4">
                            <h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.branding.hub.identity.legalTitle")}
                            </h3>
                            <div class="space-y-1.5">
                                <label for="studio-brand-support-url" class="label text-xs text-muted-foreground">
                                    ${localizer.localize("admin.branding.field.supportUrl")}
                                </label>
                                <input id="studio-brand-support-url"
                                       type="text"
                                       class="input w-full font-mono text-xs"
                                       value="${branding != null && branding.supportUrl() != null ? branding.supportUrl() : ""}"
                                       placeholder="https://... / mailto:..."
                                       data-studio-brand-field="supportUrl"
                                       autocomplete="off"
                                       readonly="${readOnly}">
                            </div>
                            <div class="space-y-1.5">
                                <label for="studio-brand-privacy-url" class="label text-xs text-muted-foreground">
                                    ${localizer.localize("admin.branding.field.privacyUrl")}
                                </label>
                                <input id="studio-brand-privacy-url"
                                       type="text"
                                       class="input w-full font-mono text-xs"
                                       value="${branding != null && branding.privacyUrl() != null ? branding.privacyUrl() : ""}"
                                       placeholder="https://example.com/privacy"
                                       data-studio-brand-field="privacyUrl"
                                       autocomplete="off"
                                       readonly="${readOnly}">
                            </div>
                            <div class="space-y-1.5">
                                <label for="studio-brand-terms-url" class="label text-xs text-muted-foreground">
                                    ${localizer.localize("admin.branding.field.termsUrl")}
                                </label>
                                <input id="studio-brand-terms-url"
                                       type="text"
                                       class="input w-full font-mono text-xs"
                                       value="${branding != null && branding.termsUrl() != null ? branding.termsUrl() : ""}"
                                       placeholder="https://example.com/terms"
                                       data-studio-brand-field="termsUrl"
                                       autocomplete="off"
                                       readonly="${readOnly}">
                            </div>
                        </div>
                    </section>
                </aside>
            </div>

            <%-- Progressive Fallback Save Form --%>
            <form id="branding-studio-save-form"
                  method="post"
                  action="/admin/realms/${realm.name()}/branding/theme-studio"
                  class="hidden">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <input type="hidden" name="themeConfigJson" data-studio-json-input value="${initialThemeJson}">
                <input type="hidden" name="displayName" data-studio-brand-hidden="displayName" value="${branding != null && branding.displayName() != null ? branding.displayName() : ""}">
                <input type="hidden" name="footerText" data-studio-brand-hidden="footerText" value="${branding != null && branding.footerText() != null ? branding.footerText() : ""}">
                <input type="hidden" name="supportUrl" data-studio-brand-hidden="supportUrl" value="${branding != null && branding.supportUrl() != null ? branding.supportUrl() : ""}">
                <input type="hidden" name="privacyUrl" data-studio-brand-hidden="privacyUrl" value="${branding != null && branding.privacyUrl() != null ? branding.privacyUrl() : ""}">
                <input type="hidden" name="termsUrl" data-studio-brand-hidden="termsUrl" value="${branding != null && branding.termsUrl() != null ? branding.termsUrl() : ""}">
            </form>

            <%-- Reset to Default Confirmation Dialog --%>
            @if(!readOnly)
                <dialog id="studio-reset-dialog"
                        class="dialog"
                        aria-labelledby="studio-reset-dialog-title"
                        aria-describedby="studio-reset-dialog-desc">
                    <div>
                        <header>
                            <h2 id="studio-reset-dialog-title">${localizer.localize("admin.branding.studio.resetDialog.title")}</h2>
                            <p id="studio-reset-dialog-desc">${localizer.localize("admin.branding.studio.resetDialog.description")}</p>
                        </header>
                        <footer>
                            <button type="button" class="btn" data-variant="outline" data-studio-reset-cancel>
                                ${localizer.localize("common.cancel")}
                            </button>
                            <button type="button" class="btn" data-variant="primary" data-studio-reset-confirm>
                                ${localizer.localize("admin.branding.studio.resetDialog.confirm")}
                            </button>
                        </footer>
                    </div>
                </dialog>
            @endif
        </div>
    `
)
