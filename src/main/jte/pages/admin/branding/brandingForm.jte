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

!{
    String activeRadius = branding.borderRadius() != null ? branding.borderRadius() : "md";
}

<div id="realm-branding-editor" class="flex-1 flex flex-col">
    <form id="realm-branding-form"
          method="post"
          action="/admin/realms/${realm.name()}/branding"
          hx-post="/admin/realms/${realm.name()}/branding"
          hx-target="#realm-branding-editor"
          hx-swap="outerHTML"
          hx-disinherit="hx-target hx-swap"
          class="flex-1 flex flex-col">
        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

        <div class="space-y-5 flex-1">
            @if(brandingErrorMessage != null)
                <div role="alert" class="alert" data-variant="destructive" data-branding-error="true">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section data-branding-error-message>${brandingErrorMessage}</section>
                </div>
            @endif

            @if(brandingStatusMessage != null)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                    <section>${brandingStatusMessage}</section>
                </div>
            @endif

            <div class="grid grid-cols-3 rounded-lg bg-muted p-1 gap-1"
                 role="tablist"
                 aria-label="${localizer.text("admin.branding.tabs.label")}">
                <button type="button"
                        role="tab"
                        id="branding-tab-identity"
                        aria-controls="branding-panel-identity"
                        aria-selected="true"
                        data-branding-tab="identity"
                        data-active="true"
                        class="segmented-pill justify-center">
                    ${localizer.localize("admin.branding.tab.identity")}
                </button>
                <button type="button"
                        role="tab"
                        id="branding-tab-colors"
                        aria-controls="branding-panel-colors"
                        aria-selected="false"
                        data-branding-tab="colors"
                        data-active="false"
                        class="segmented-pill justify-center">
                    ${localizer.localize("admin.branding.tab.colors")}
                </button>
                <button type="button"
                        role="tab"
                        id="branding-tab-radius"
                        aria-controls="branding-panel-radius"
                        aria-selected="false"
                        data-branding-tab="radius"
                        data-active="false"
                        class="segmented-pill justify-center">
                    ${localizer.localize("admin.branding.tab.radius")}
                </button>
            </div>

            <div id="branding-panel-identity"
                 role="tabpanel"
                 aria-labelledby="branding-tab-identity"
                 data-branding-tab-panel="identity"
                 class="space-y-4">
                <div class="space-y-1.5">
                    <label for="branding-display-name" class="label">${localizer.localize("admin.branding.field.displayName")}</label>
                    <input id="branding-display-name"
                           name="displayName"
                           type="text"
                           maxlength="${RealmBranding.MAX_DISPLAY_NAME_LENGTH}"
                           value="${branding.displayName() != null ? branding.displayName() : ""}"
                           class="input w-full"
                           placeholder="${localizer.text("admin.branding.field.displayNamePlaceholder")}"
                           autocomplete="off">
                </div>

                <div class="grid gap-3 sm:grid-cols-2">
                    <div class="space-y-1.5">
                        <label for="branding-logo-url" class="label">${localizer.localize("admin.branding.field.logoUrl")}</label>
                        <input id="branding-logo-url"
                               name="logoUrl"
                               type="text"
                               value="${branding.logoUrl() != null ? branding.logoUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="${localizer.text("admin.branding.field.logoUrlPlaceholder")}"
                               autocomplete="off">
                    </div>
                    <div class="space-y-1.5">
                        <label for="branding-logo-dark-url" class="label">${localizer.localize("admin.branding.field.logoDarkUrl")}</label>
                        <input id="branding-logo-dark-url"
                               name="logoDarkUrl"
                               type="text"
                               value="${branding.logoDarkUrl() != null ? branding.logoDarkUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="${localizer.text("admin.branding.field.logoDarkUrlPlaceholder")}"
                               autocomplete="off">
                    </div>
                </div>

                <div class="space-y-1.5">
                    <label for="branding-favicon-url" class="label">${localizer.localize("admin.branding.field.faviconUrl")}</label>
                    <input id="branding-favicon-url"
                           name="faviconUrl"
                           type="text"
                           value="${branding.faviconUrl() != null ? branding.faviconUrl() : ""}"
                           class="input w-full font-mono text-xs"
                           placeholder="${localizer.text("admin.branding.field.faviconUrlPlaceholder")}"
                           autocomplete="off">
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.field.assetUrlHelp")}</p>
                </div>

                <div class="space-y-3 pt-1">
                    <div class="space-y-1.5">
                        <label for="branding-support-url" class="label">${localizer.localize("admin.branding.field.supportUrl")}</label>
                        <input id="branding-support-url"
                               name="supportUrl"
                               type="text"
                               value="${branding.supportUrl() != null ? branding.supportUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="https://... / mailto:..."
                               autocomplete="off">
                    </div>
                    <div class="space-y-1.5">
                        <label for="branding-privacy-url" class="label">${localizer.localize("admin.branding.field.privacyUrl")}</label>
                        <input id="branding-privacy-url"
                               name="privacyUrl"
                               type="text"
                               value="${branding.privacyUrl() != null ? branding.privacyUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="https://example.com/privacy"
                               autocomplete="off">
                    </div>
                    <div class="space-y-1.5">
                        <label for="branding-terms-url" class="label">${localizer.localize("admin.branding.field.termsUrl")}</label>
                        <input id="branding-terms-url"
                               name="termsUrl"
                               type="text"
                               value="${branding.termsUrl() != null ? branding.termsUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="https://example.com/terms"
                               autocomplete="off">
                    </div>
                    <div class="space-y-1.5">
                        <label for="branding-footer-text" class="label">${localizer.localize("admin.branding.field.footerText")}</label>
                        <input id="branding-footer-text"
                               name="footerText"
                               type="text"
                               maxlength="${RealmBranding.MAX_FOOTER_TEXT_LENGTH}"
                               value="${branding.footerText() != null ? branding.footerText() : ""}"
                               class="input w-full"
                               placeholder="${localizer.text("admin.branding.field.footerTextPlaceholder")}"
                               autocomplete="off">
                    </div>
                </div>
            </div>

            <div id="branding-panel-colors"
                 role="tabpanel"
                 aria-labelledby="branding-tab-colors"
                 data-branding-tab-panel="colors"
                 class="hidden space-y-5">
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.section.colors.description")}</p>

                <div class="space-y-2">
                    <div class="text-sm font-medium text-foreground">${localizer.localize("admin.branding.colorGroup.primary")}</div>
                    <div class="grid gap-3 sm:grid-cols-2">
                        <div class="space-y-1.5" data-color-field>
                            <label for="branding-primary-light" class="text-xs text-muted-foreground">${localizer.localize("admin.branding.preview.light")}</label>
                            <div class="flex items-center gap-1.5">
                                <span class="color-swatch-wrap" data-color-swatch-for="branding-primary-light" data-empty="${branding.primaryColorLight() == null ? "true" : "false"}">
                                    <input type="color"
                                           data-color-picker-for="branding-primary-light"
                                           value="${branding.primaryColorLight() != null ? branding.primaryColorLight() : "#171717"}"
                                           aria-label="${localizer.text("admin.branding.field.primaryColorLight")}"
                                           class="color-swatch-input">
                                </span>
                                <input id="branding-primary-light"
                                       name="primaryColorLight"
                                       type="text"
                                       maxlength="7"
                                       value="${branding.primaryColorLight() != null ? branding.primaryColorLight() : ""}"
                                       class="input w-full font-mono text-xs"
                                       placeholder="${localizer.text("admin.branding.color.defaultPlaceholder")}"
                                       autocomplete="off">
                                <button type="button"
                                        class="btn shrink-0"
                                        data-variant="ghost"
                                        data-size="icon-xs"
                                        data-color-clear="branding-primary-light"
                                        data-default-picker="#171717"
                                        title="${localizer.text("admin.branding.action.clear")}"
                                        aria-label="${localizer.text("admin.branding.action.clear")} ${localizer.text("admin.branding.field.primaryColorLight")}">
                                    @template.tag.icon(name = "close", className = "size-3.5 shrink-0")
                                </button>
                            </div>
                        </div>
                        <div class="space-y-1.5" data-color-field>
                            <label for="branding-primary-dark" class="text-xs text-muted-foreground">${localizer.localize("admin.branding.preview.dark")}</label>
                            <div class="flex items-center gap-1.5">
                                <span class="color-swatch-wrap" data-color-swatch-for="branding-primary-dark" data-empty="${branding.primaryColorDark() == null ? "true" : "false"}">
                                    <input type="color"
                                           data-color-picker-for="branding-primary-dark"
                                           value="${branding.primaryColorDark() != null ? branding.primaryColorDark() : "#e5e5e5"}"
                                           aria-label="${localizer.text("admin.branding.field.primaryColorDark")}"
                                           class="color-swatch-input">
                                </span>
                                <input id="branding-primary-dark"
                                       name="primaryColorDark"
                                       type="text"
                                       maxlength="7"
                                       value="${branding.primaryColorDark() != null ? branding.primaryColorDark() : ""}"
                                       class="input w-full font-mono text-xs"
                                       placeholder="${localizer.text("admin.branding.color.defaultPlaceholder")}"
                                       autocomplete="off">
                                <button type="button"
                                        class="btn shrink-0"
                                        data-variant="ghost"
                                        data-size="icon-xs"
                                        data-color-clear="branding-primary-dark"
                                        data-default-picker="#e5e5e5"
                                        title="${localizer.text("admin.branding.action.clear")}"
                                        aria-label="${localizer.text("admin.branding.action.clear")} ${localizer.text("admin.branding.field.primaryColorDark")}">
                                    @template.tag.icon(name = "close", className = "size-3.5 shrink-0")
                                </button>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="space-y-2 border-t pt-4">
                    <div class="text-sm font-medium text-foreground">${localizer.localize("admin.branding.colorGroup.pageBg")}</div>
                    <div class="grid gap-3 sm:grid-cols-2">
                        <div class="space-y-1.5" data-color-field>
                            <label for="branding-page-bg-light" class="text-xs text-muted-foreground">${localizer.localize("admin.branding.preview.light")}</label>
                            <div class="flex items-center gap-1.5">
                                <span class="color-swatch-wrap" data-color-swatch-for="branding-page-bg-light" data-empty="${branding.pageBgLight() == null ? "true" : "false"}">
                                    <input type="color"
                                           data-color-picker-for="branding-page-bg-light"
                                           value="${branding.pageBgLight() != null ? branding.pageBgLight() : "#ffffff"}"
                                           aria-label="${localizer.text("admin.branding.field.pageBgLight")}"
                                           class="color-swatch-input">
                                </span>
                                <input id="branding-page-bg-light"
                                       name="pageBgLight"
                                       type="text"
                                       maxlength="7"
                                       value="${branding.pageBgLight() != null ? branding.pageBgLight() : ""}"
                                       class="input w-full font-mono text-xs"
                                       placeholder="${localizer.text("admin.branding.color.defaultPlaceholder")}"
                                       autocomplete="off">
                                <button type="button"
                                        class="btn shrink-0"
                                        data-variant="ghost"
                                        data-size="icon-xs"
                                        data-color-clear="branding-page-bg-light"
                                        data-default-picker="#ffffff"
                                        title="${localizer.text("admin.branding.action.clear")}"
                                        aria-label="${localizer.text("admin.branding.action.clear")} ${localizer.text("admin.branding.field.pageBgLight")}">
                                    @template.tag.icon(name = "close", className = "size-3.5 shrink-0")
                                </button>
                            </div>
                        </div>
                        <div class="space-y-1.5" data-color-field>
                            <label for="branding-page-bg-dark" class="text-xs text-muted-foreground">${localizer.localize("admin.branding.preview.dark")}</label>
                            <div class="flex items-center gap-1.5">
                                <span class="color-swatch-wrap" data-color-swatch-for="branding-page-bg-dark" data-empty="${branding.pageBgDark() == null ? "true" : "false"}">
                                    <input type="color"
                                           data-color-picker-for="branding-page-bg-dark"
                                           value="${branding.pageBgDark() != null ? branding.pageBgDark() : "#0a0a0a"}"
                                           aria-label="${localizer.text("admin.branding.field.pageBgDark")}"
                                           class="color-swatch-input">
                                </span>
                                <input id="branding-page-bg-dark"
                                       name="pageBgDark"
                                       type="text"
                                       maxlength="7"
                                       value="${branding.pageBgDark() != null ? branding.pageBgDark() : ""}"
                                       class="input w-full font-mono text-xs"
                                       placeholder="${localizer.text("admin.branding.color.defaultPlaceholder")}"
                                       autocomplete="off">
                                <button type="button"
                                        class="btn shrink-0"
                                        data-variant="ghost"
                                        data-size="icon-xs"
                                        data-color-clear="branding-page-bg-dark"
                                        data-default-picker="#0a0a0a"
                                        title="${localizer.text("admin.branding.action.clear")}"
                                        aria-label="${localizer.text("admin.branding.action.clear")} ${localizer.text("admin.branding.field.pageBgDark")}">
                                    @template.tag.icon(name = "close", className = "size-3.5 shrink-0")
                                </button>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="space-y-2 border-t pt-4">
                    <div class="text-sm font-medium text-foreground">${localizer.localize("admin.branding.colorGroup.cardBg")}</div>
                    <div class="grid gap-3 sm:grid-cols-2">
                        <div class="space-y-1.5" data-color-field>
                            <label for="branding-card-bg-light" class="text-xs text-muted-foreground">${localizer.localize("admin.branding.preview.light")}</label>
                            <div class="flex items-center gap-1.5">
                                <span class="color-swatch-wrap" data-color-swatch-for="branding-card-bg-light" data-empty="${branding.cardBgLight() == null ? "true" : "false"}">
                                    <input type="color"
                                           data-color-picker-for="branding-card-bg-light"
                                           value="${branding.cardBgLight() != null ? branding.cardBgLight() : "#ffffff"}"
                                           aria-label="${localizer.text("admin.branding.field.cardBgLight")}"
                                           class="color-swatch-input">
                                </span>
                                <input id="branding-card-bg-light"
                                       name="cardBgLight"
                                       type="text"
                                       maxlength="7"
                                       value="${branding.cardBgLight() != null ? branding.cardBgLight() : ""}"
                                       class="input w-full font-mono text-xs"
                                       placeholder="${localizer.text("admin.branding.color.defaultPlaceholder")}"
                                       autocomplete="off">
                                <button type="button"
                                        class="btn shrink-0"
                                        data-variant="ghost"
                                        data-size="icon-xs"
                                        data-color-clear="branding-card-bg-light"
                                        data-default-picker="#ffffff"
                                        title="${localizer.text("admin.branding.action.clear")}"
                                        aria-label="${localizer.text("admin.branding.action.clear")} ${localizer.text("admin.branding.field.cardBgLight")}">
                                    @template.tag.icon(name = "close", className = "size-3.5 shrink-0")
                                </button>
                            </div>
                        </div>
                        <div class="space-y-1.5" data-color-field>
                            <label for="branding-card-bg-dark" class="text-xs text-muted-foreground">${localizer.localize("admin.branding.preview.dark")}</label>
                            <div class="flex items-center gap-1.5">
                                <span class="color-swatch-wrap" data-color-swatch-for="branding-card-bg-dark" data-empty="${branding.cardBgDark() == null ? "true" : "false"}">
                                    <input type="color"
                                           data-color-picker-for="branding-card-bg-dark"
                                           value="${branding.cardBgDark() != null ? branding.cardBgDark() : "#171717"}"
                                           aria-label="${localizer.text("admin.branding.field.cardBgDark")}"
                                           class="color-swatch-input">
                                </span>
                                <input id="branding-card-bg-dark"
                                       name="cardBgDark"
                                       type="text"
                                       maxlength="7"
                                       value="${branding.cardBgDark() != null ? branding.cardBgDark() : ""}"
                                       class="input w-full font-mono text-xs"
                                       placeholder="${localizer.text("admin.branding.color.defaultPlaceholder")}"
                                       autocomplete="off">
                                <button type="button"
                                        class="btn shrink-0"
                                        data-variant="ghost"
                                        data-size="icon-xs"
                                        data-color-clear="branding-card-bg-dark"
                                        data-default-picker="#171717"
                                        title="${localizer.text("admin.branding.action.clear")}"
                                        aria-label="${localizer.text("admin.branding.action.clear")} ${localizer.text("admin.branding.field.cardBgDark")}">
                                    @template.tag.icon(name = "close", className = "size-3.5 shrink-0")
                                </button>
                            </div>
                        </div>
                    </div>
                </div>

                <div role="note" class="rounded-lg border bg-muted/40 px-3 py-2.5 flex items-start gap-2 text-xs text-muted-foreground">
                    @template.tag.icon(name = "info", className = "size-4 shrink-0 mt-0.5 text-foreground/70")
                    <p>${localizer.localize("admin.branding.colors.wcagNote")}</p>
                </div>
            </div>

            <div id="branding-panel-radius"
                 role="tabpanel"
                 aria-labelledby="branding-tab-radius"
                 data-branding-tab-panel="radius"
                 class="hidden space-y-4">
                <div class="space-y-1">
                    <div class="text-sm font-medium text-foreground">${localizer.localize("admin.branding.field.borderRadius")}</div>
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.section.radius.description")}</p>
                </div>

                <fieldset class="grid grid-cols-5 gap-2" aria-label="${localizer.text("admin.branding.field.borderRadius")}">
                    <label class="radius-option">
                        <input type="radio" name="borderRadius" value="sharp" class="sr-only" checked="${"sharp".equals(activeRadius)}">
                        <span class="radius-sample rounded-none" aria-hidden="true"></span>
                        <span class="text-xs font-medium">${localizer.localize("admin.branding.radius.short.sharp")}</span>
                        <span class="text-[10px] font-mono text-muted-foreground">0px</span>
                    </label>
                    <label class="radius-option">
                        <input type="radio" name="borderRadius" value="sm" class="sr-only" checked="${"sm".equals(activeRadius)}">
                        <span class="radius-sample rounded-sm" aria-hidden="true"></span>
                        <span class="text-xs font-medium">${localizer.localize("admin.branding.radius.short.sm")}</span>
                        <span class="text-[10px] font-mono text-muted-foreground">4px</span>
                    </label>
                    <label class="radius-option">
                        <input type="radio" name="borderRadius" value="md" class="sr-only" checked="${"md".equals(activeRadius)}">
                        <span class="radius-sample rounded-md" aria-hidden="true"></span>
                        <span class="text-xs font-medium">${localizer.localize("admin.branding.radius.short.md")}</span>
                        <span class="text-[10px] font-mono text-muted-foreground">10px</span>
                    </label>
                    <label class="radius-option">
                        <input type="radio" name="borderRadius" value="lg" class="sr-only" checked="${"lg".equals(activeRadius)}">
                        <span class="radius-sample rounded-lg" aria-hidden="true"></span>
                        <span class="text-xs font-medium">${localizer.localize("admin.branding.radius.short.lg")}</span>
                        <span class="text-[10px] font-mono text-muted-foreground">12px</span>
                    </label>
                    <label class="radius-option">
                        <input type="radio" name="borderRadius" value="xl" class="sr-only" checked="${"xl".equals(activeRadius)}">
                        <span class="radius-sample rounded-xl" aria-hidden="true"></span>
                        <span class="text-xs font-medium">${localizer.localize("admin.branding.radius.short.xl")}</span>
                        <span class="text-[10px] font-mono text-muted-foreground">16px</span>
                    </label>
                </fieldset>
            </div>
        </div>

        <div class="border-t pt-4 mt-6 flex flex-wrap items-center justify-between gap-3">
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
        </div>
    </form>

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
</div>
