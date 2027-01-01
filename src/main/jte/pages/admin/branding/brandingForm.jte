@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.branding.domain.BrandingJsonCodec
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.LogoPosition
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmBranding branding
@param BrandingThemeConfig effectiveTheme = null
@param String effectiveThemeJson = null
@param String fontsJson = null
@param String submittedPrimaryColor = null
@param String submittedPageBackground = null
@param boolean oobUpdateStudioBadges = false
@param String brandingErrorMessage = null
@param String brandingStatusMessage = null

!{
    BrandingThemeConfig resolvedTheme = effectiveTheme != null
            ? effectiveTheme
            : BrandingThemeConfig.resolveEffective(branding);
    String resolvedThemeJson = effectiveThemeJson != null
            ? effectiveThemeJson
            : BrandingJsonCodec.themeConfigToJson(resolvedTheme);
    String resolvedFontsJson = fontsJson != null
            ? fontsJson
            : BrandingJsonCodec.fontsToJson();
    String realmFallbackName = (realm.displayName() != null && !realm.displayName().isBlank())
            ? realm.displayName()
            : localizer.text("app.name");
    String brandDisplayName = localizer.effectiveBrandName(branding, realm.displayName());
    String effectiveLogoUrl = brandingErrorMessage != null
            ? (branding != null && branding.logoUrl() != null ? branding.logoUrl() : "")
            : (resolvedTheme.widget().logoUrl() != null ? resolvedTheme.widget().logoUrl() : "");
    String primaryColorText = submittedPrimaryColor != null
            ? submittedPrimaryColor
            : resolvedTheme.colors().primaryButton();
    String primaryPickerValue = (primaryColorText != null && RealmBranding.HEX_COLOR_PATTERN.matcher(primaryColorText.trim()).matches())
            ? primaryColorText.trim().toLowerCase()
            : resolvedTheme.colors().primaryButton();
    String pageBgText = submittedPageBackground != null
            ? submittedPageBackground
            : resolvedTheme.colors().pageBackground();
    String pageBgPickerValue = (pageBgText != null && RealmBranding.HEX_COLOR_PATTERN.matcher(pageBgText.trim()).matches())
            ? pageBgText.trim().toLowerCase()
            : resolvedTheme.colors().pageBackground();
    String activeFontName = resolvedTheme.fonts().fontFamily().displayName();
    String activeLayoutKey = "admin.branding.studio.layout." + resolvedTheme.page().pageLayout().cssValue();
    int textOverrideCount = branding != null && branding.textOverrides() != null
            ? branding.textOverrides().totalOverrideCount()
            : 0;
    int customizedLocaleCount = branding != null && branding.textOverrides() != null
            ? branding.textOverrides().locales().size()
            : 0;
    boolean readOnly = layout.readOnly();
}

<div id="realm-branding-editor">
    <form id="realm-branding-form"
          method="post"
          action="/admin/realms/${realm.name()}/branding"
          hx-post="/admin/realms/${realm.name()}/branding"
          hx-target="#realm-branding-editor"
          hx-swap="outerHTML"
          hx-disinherit="hx-target hx-swap"
          class="card">
        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

        <header class="border-b">
            <h2 id="branding-quick-hub-heading" class="card-title">
                ${localizer.localize("admin.branding.hub.quick.title")}
            </h2>
            <p class="card-description">
                ${localizer.localize("admin.branding.hub.quick.description")}
            </p>
            <div class="card-action">
                @template.tag.statusBadge(
                    variant = branding.isCustomized() ? "info" : "neutral",
                    label = @`${localizer.localize(branding.isCustomized() ? "admin.branding.hub.status.customized" : "admin.branding.hub.status.default")}`
                )
            </div>
        </header>

        <section class="space-y-5">
            @if(brandingErrorMessage != null)
                <div role="alert" class="alert" data-variant="destructive" data-branding-error="true">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section data-branding-error-message>${brandingErrorMessage}</section>
                </div>
            @endif

            <div class="grid gap-6 lg:grid-cols-12 items-start">
                <%-- Left Column: 4 High-Frequency Quick Branding Fields --%>
                <div class="lg:col-span-6 space-y-4">
                    <div class="space-y-2">
                        <label for="branding-display-name" class="label">${localizer.localize("admin.branding.field.displayName")}</label>
                        <input id="branding-display-name"
                               name="displayName"
                               type="text"
                               maxlength="${RealmBranding.MAX_DISPLAY_NAME_LENGTH}"
                               value="${branding.displayName() != null ? branding.displayName() : ""}"
                               class="input w-full"
                               placeholder="${realmFallbackName}"
                               autocomplete="off"
                               readonly="${readOnly}">
                    </div>

                    <div class="space-y-2">
                        <label for="branding-logo-url" class="label">${localizer.localize("admin.branding.hub.quick.logoUrl")}</label>
                        <input id="branding-logo-url"
                               name="logoUrl"
                               type="text"
                               value="${effectiveLogoUrl}"
                               class="input w-full font-mono text-xs"
                               placeholder="${localizer.text("admin.branding.field.logoUrlPlaceholder")}"
                               autocomplete="off"
                               readonly="${readOnly}">
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.field.assetUrlHelp")}</p>
                    </div>

                    <div class="grid gap-4 sm:grid-cols-2">
                        <div class="space-y-2">
                            <label for="branding-primary-color" class="label">${localizer.localize("admin.branding.hub.quick.primaryColor")}</label>
                            <div class="flex items-center gap-2">
                                <span class="color-swatch-wrap">
                                    <input type="color"
                                           data-hub-color-picker="primaryColor"
                                           value="${primaryPickerValue}"
                                           aria-label="${localizer.text("admin.branding.hub.quick.primaryColor")}"
                                           class="color-swatch-input"
                                           disabled="${readOnly}">
                                </span>
                                <input id="branding-primary-color"
                                       name="primaryColor"
                                       type="text"
                                       maxlength="7"
                                       value="${primaryColorText}"
                                       class="input w-full font-mono text-xs uppercase"
                                       placeholder="#4f46e5"
                                       autocomplete="off"
                                       spellcheck="false"
                                       readonly="${readOnly}">
                            </div>
                        </div>

                        <div class="space-y-2">
                            <label for="branding-page-background" class="label">${localizer.localize("admin.branding.hub.quick.pageBackground")}</label>
                            <div class="flex items-center gap-2">
                                <span class="color-swatch-wrap">
                                    <input type="color"
                                           data-hub-color-picker="pageBackground"
                                           value="${pageBgPickerValue}"
                                           aria-label="${localizer.text("admin.branding.hub.quick.pageBackground")}"
                                           class="color-swatch-input"
                                           disabled="${readOnly}">
                                </span>
                                <input id="branding-page-background"
                                       name="pageBackground"
                                       type="text"
                                       maxlength="7"
                                       value="${pageBgText}"
                                       class="input w-full font-mono text-xs uppercase"
                                       placeholder="#09090b"
                                       autocomplete="off"
                                       spellcheck="false"
                                       readonly="${readOnly}">
                            </div>
                        </div>
                    </div>
                </div>

                <%-- Right Column: Miniature Browser-Framed Live Preview --%>
                <div class="lg:col-span-6">
                    <div class="hub-mini-preview-frame" aria-label="${localizer.text("admin.branding.hub.quick.previewLabel")}">
                        <div class="hub-mini-browser-bar">
                            @template.tag.icon(name = "lock", className = "size-3 shrink-0")
                            <span class="font-mono text-[11px] truncate">https://.../realms/${realm.name()}/login</span>
                        </div>
                        <div class="wb-auth-page hub-mini-preview-stage flex flex-col justify-center px-5 py-7"
                             data-hub-preview-stage
                             data-initial-theme="${resolvedThemeJson}"
                             data-fonts="${resolvedFontsJson}"
                             data-realm-fallback-name="${realmFallbackName}"
                             data-page-layout="${resolvedTheme.page().pageLayout().cssValue()}"
                             data-logo-position="${resolvedTheme.widget().logoPosition().cssValue()}"
                             data-header-align="${resolvedTheme.widget().headerTextAlignment().cssValue()}">
                            <div class="wb-auth-shell w-full max-w-[260px] space-y-3.5">
                                <div class="wb-auth-brand flex items-center gap-2"
                                     data-hub-brand-row
                                     hidden="${resolvedTheme.widget().logoPosition() == LogoPosition.NONE}">
                                    <img data-hub-logo-img
                                         alt="${brandDisplayName}"
                                         class="hub-mini-logo w-auto max-w-[120px] object-contain"
                                         hidden>
                                    <span data-hub-logo-default class="inline-flex items-center justify-center shrink-0">
                                        @template.tag.icon(name = "logo", className = "size-4 shrink-0")
                                    </span>
                                    <span class="text-xs font-semibold tracking-tight truncate" data-hub-brand-name>${brandDisplayName}</span>
                                </div>

                                <div class="wb-auth-card p-4 space-y-3">
                                    <div class="wb-auth-header space-y-0.5">
                                        <p class="wb-auth-title hub-mini-title truncate" data-hub-card-heading>${brandDisplayName}</p>
                                        <p class="wb-auth-subtitle hub-mini-subtitle truncate">${localizer.localize("login.subtitle")}</p>
                                    </div>

                                    <div class="space-y-2" aria-hidden="true">
                                        <div class="input hub-mini-input flex items-center text-muted-foreground">alice@acme.test</div>
                                        <div class="input hub-mini-input flex items-center text-muted-foreground">••••••••••</div>
                                        <div class="btn hub-mini-btn w-full" data-variant="primary">${localizer.localize("login.action.signIn")}</div>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </section>

        @if(layout.canEditActiveRealm())
            <footer class="flex-wrap justify-between gap-3">
                <button type="submit"
                        form="reset-branding-form"
                        class="btn"
                        data-variant="outline">
                    @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.branding.action.reset")}</span>
                </button>

                <button type="submit" class="btn" data-variant="primary">
                    ${localizer.localize("common.save")}
                </button>
            </footer>
        @endif
    </form>

    @if(layout.canEditActiveRealm())
        <form id="reset-branding-form"
              method="post"
              action="/admin/realms/${realm.name()}/branding/reset"
              hx-post="/admin/realms/${realm.name()}/branding/reset"
              hx-target="#realm-branding-editor"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              hx-confirm="${localizer.text("admin.branding.confirm.reset")}"
              class="hidden">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
        </form>
    @endif
</div>

@if(oobUpdateStudioBadges)
    <section id="branding-theme-studio-badges" hx-swap-oob="true" class="mt-auto flex flex-wrap items-center gap-2 pt-1">
        <span class="badge" data-variant="secondary">
            ${localizer.localize("admin.branding.hub.summary.font", activeFontName)}
        </span>
        <span class="badge" data-variant="outline">
            ${localizer.localize("admin.branding.hub.summary.layout", localizer.text(activeLayoutKey))}
        </span>
    </section>

    <section id="branding-text-studio-badges" hx-swap-oob="true" class="mt-auto flex flex-wrap items-center gap-2 pt-1">
        @if(textOverrideCount > 0)
            <span class="badge tabular-nums" data-variant="secondary">
                ${localizer.localize("admin.branding.hub.summary.overrides", textOverrideCount)}
            </span>
            <span class="badge tabular-nums" data-variant="outline">
                ${localizer.localize("admin.branding.hub.summary.localesCustomized", customizedLocaleCount)}
            </span>
        @else
            <span class="badge" data-variant="outline">
                ${localizer.localize("admin.branding.hub.summary.defaultCopy")}
            </span>
        @endif
    </section>
@endif
