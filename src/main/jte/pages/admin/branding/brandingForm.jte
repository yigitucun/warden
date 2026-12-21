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

<form id="realm-branding-form"
      method="post"
      action="/admin/realms/${realm.name()}/branding"
      hx-post="/admin/realms/${realm.name()}/branding"
      hx-target="#realm-branding-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-6">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(brandingErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${brandingErrorMessage}</section>
        </div>
    @endif

    @if(brandingStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${brandingStatusMessage}</section>
        </div>
    @endif

    <div class="space-y-4">
        <div class="space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.branding.section.identity.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.branding.section.identity.description")}</p>
        </div>

        <div class="space-y-2">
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

        <div class="grid gap-4 sm:grid-cols-2">
            <div class="space-y-2">
                <label for="branding-logo-url" class="label">${localizer.localize("admin.branding.field.logoUrl")}</label>
                <input id="branding-logo-url"
                       name="logoUrl"
                       type="text"
                       value="${branding.logoUrl() != null ? branding.logoUrl() : ""}"
                       class="input w-full font-mono text-xs"
                       placeholder="${localizer.text("admin.branding.field.logoUrlPlaceholder")}"
                       autocomplete="off">
            </div>
            <div class="space-y-2">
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

        <div class="space-y-2">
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

        <div class="grid gap-4 sm:grid-cols-3">
            <div class="space-y-2">
                <label for="branding-support-url" class="label">${localizer.localize("admin.branding.field.supportUrl")}</label>
                <input id="branding-support-url"
                       name="supportUrl"
                       type="text"
                       value="${branding.supportUrl() != null ? branding.supportUrl() : ""}"
                       class="input w-full font-mono text-xs"
                       placeholder="https://... / mailto:..."
                       autocomplete="off">
            </div>
            <div class="space-y-2">
                <label for="branding-privacy-url" class="label">${localizer.localize("admin.branding.field.privacyUrl")}</label>
                <input id="branding-privacy-url"
                       name="privacyUrl"
                       type="text"
                       value="${branding.privacyUrl() != null ? branding.privacyUrl() : ""}"
                       class="input w-full font-mono text-xs"
                       placeholder="https://example.com/privacy"
                       autocomplete="off">
            </div>
            <div class="space-y-2">
                <label for="branding-terms-url" class="label">${localizer.localize("admin.branding.field.termsUrl")}</label>
                <input id="branding-terms-url"
                       name="termsUrl"
                       type="text"
                       value="${branding.termsUrl() != null ? branding.termsUrl() : ""}"
                       class="input w-full font-mono text-xs"
                       placeholder="https://example.com/terms"
                       autocomplete="off">
            </div>
        </div>

        <div class="space-y-2">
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

    <div class="border-t pt-5 space-y-4">
        <div class="space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.branding.section.colors.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.branding.section.colors.description")}</p>
        </div>

        <div class="grid gap-4 sm:grid-cols-2">
            <div class="space-y-2" data-color-field>
                <label for="branding-primary-light" class="label">${localizer.localize("admin.branding.field.primaryColorLight")}</label>
                <div class="flex items-center gap-2">
                    <input type="color"
                           data-color-picker-for="branding-primary-light"
                           value="${branding.primaryColorLight() != null ? branding.primaryColorLight() : "#171717"}"
                           aria-label="${localizer.text("admin.branding.field.primaryColorLight")}"
                           class="h-8 w-10 shrink-0 cursor-pointer rounded-md border bg-background p-0.5">
                    <input id="branding-primary-light"
                           name="primaryColorLight"
                           type="text"
                           maxlength="7"
                           value="${branding.primaryColorLight() != null ? branding.primaryColorLight() : ""}"
                           class="input w-full font-mono text-xs"
                           placeholder="#2563eb"
                           autocomplete="off">
                    <button type="button"
                            class="btn shrink-0"
                            data-variant="ghost"
                            data-size="xs"
                            data-color-clear="branding-primary-light"
                            data-default-picker="#171717">
                        ${localizer.localize("admin.branding.action.clear")}
                    </button>
                </div>
            </div>
            <div class="space-y-2" data-color-field>
                <label for="branding-primary-dark" class="label">${localizer.localize("admin.branding.field.primaryColorDark")}</label>
                <div class="flex items-center gap-2">
                    <input type="color"
                           data-color-picker-for="branding-primary-dark"
                           value="${branding.primaryColorDark() != null ? branding.primaryColorDark() : "#e5e5e5"}"
                           aria-label="${localizer.text("admin.branding.field.primaryColorDark")}"
                           class="h-8 w-10 shrink-0 cursor-pointer rounded-md border bg-background p-0.5">
                    <input id="branding-primary-dark"
                           name="primaryColorDark"
                           type="text"
                           maxlength="7"
                           value="${branding.primaryColorDark() != null ? branding.primaryColorDark() : ""}"
                           class="input w-full font-mono text-xs"
                           placeholder="#60a5fa"
                           autocomplete="off">
                    <button type="button"
                            class="btn shrink-0"
                            data-variant="ghost"
                            data-size="xs"
                            data-color-clear="branding-primary-dark"
                            data-default-picker="#e5e5e5">
                        ${localizer.localize("admin.branding.action.clear")}
                    </button>
                </div>
            </div>

            <div class="space-y-2" data-color-field>
                <label for="branding-page-bg-light" class="label">${localizer.localize("admin.branding.field.pageBgLight")}</label>
                <div class="flex items-center gap-2">
                    <input type="color"
                           data-color-picker-for="branding-page-bg-light"
                           value="${branding.pageBgLight() != null ? branding.pageBgLight() : "#ffffff"}"
                           aria-label="${localizer.text("admin.branding.field.pageBgLight")}"
                           class="h-8 w-10 shrink-0 cursor-pointer rounded-md border bg-background p-0.5">
                    <input id="branding-page-bg-light"
                           name="pageBgLight"
                           type="text"
                           maxlength="7"
                           value="${branding.pageBgLight() != null ? branding.pageBgLight() : ""}"
                           class="input w-full font-mono text-xs"
                           placeholder="#f8fafc"
                           autocomplete="off">
                    <button type="button"
                            class="btn shrink-0"
                            data-variant="ghost"
                            data-size="xs"
                            data-color-clear="branding-page-bg-light"
                            data-default-picker="#ffffff">
                        ${localizer.localize("admin.branding.action.clear")}
                    </button>
                </div>
            </div>
            <div class="space-y-2" data-color-field>
                <label for="branding-page-bg-dark" class="label">${localizer.localize("admin.branding.field.pageBgDark")}</label>
                <div class="flex items-center gap-2">
                    <input type="color"
                           data-color-picker-for="branding-page-bg-dark"
                           value="${branding.pageBgDark() != null ? branding.pageBgDark() : "#0a0a0a"}"
                           aria-label="${localizer.text("admin.branding.field.pageBgDark")}"
                           class="h-8 w-10 shrink-0 cursor-pointer rounded-md border bg-background p-0.5">
                    <input id="branding-page-bg-dark"
                           name="pageBgDark"
                           type="text"
                           maxlength="7"
                           value="${branding.pageBgDark() != null ? branding.pageBgDark() : ""}"
                           class="input w-full font-mono text-xs"
                           placeholder="#09090b"
                           autocomplete="off">
                    <button type="button"
                            class="btn shrink-0"
                            data-variant="ghost"
                            data-size="xs"
                            data-color-clear="branding-page-bg-dark"
                            data-default-picker="#0a0a0a">
                        ${localizer.localize("admin.branding.action.clear")}
                    </button>
                </div>
            </div>

            <div class="space-y-2" data-color-field>
                <label for="branding-card-bg-light" class="label">${localizer.localize("admin.branding.field.cardBgLight")}</label>
                <div class="flex items-center gap-2">
                    <input type="color"
                           data-color-picker-for="branding-card-bg-light"
                           value="${branding.cardBgLight() != null ? branding.cardBgLight() : "#ffffff"}"
                           aria-label="${localizer.text("admin.branding.field.cardBgLight")}"
                           class="h-8 w-10 shrink-0 cursor-pointer rounded-md border bg-background p-0.5">
                    <input id="branding-card-bg-light"
                           name="cardBgLight"
                           type="text"
                           maxlength="7"
                           value="${branding.cardBgLight() != null ? branding.cardBgLight() : ""}"
                           class="input w-full font-mono text-xs"
                           placeholder="#ffffff"
                           autocomplete="off">
                    <button type="button"
                            class="btn shrink-0"
                            data-variant="ghost"
                            data-size="xs"
                            data-color-clear="branding-card-bg-light"
                            data-default-picker="#ffffff">
                        ${localizer.localize("admin.branding.action.clear")}
                    </button>
                </div>
            </div>
            <div class="space-y-2" data-color-field>
                <label for="branding-card-bg-dark" class="label">${localizer.localize("admin.branding.field.cardBgDark")}</label>
                <div class="flex items-center gap-2">
                    <input type="color"
                           data-color-picker-for="branding-card-bg-dark"
                           value="${branding.cardBgDark() != null ? branding.cardBgDark() : "#171717"}"
                           aria-label="${localizer.text("admin.branding.field.cardBgDark")}"
                           class="h-8 w-10 shrink-0 cursor-pointer rounded-md border bg-background p-0.5">
                    <input id="branding-card-bg-dark"
                           name="cardBgDark"
                           type="text"
                           maxlength="7"
                           value="${branding.cardBgDark() != null ? branding.cardBgDark() : ""}"
                           class="input w-full font-mono text-xs"
                           placeholder="#18181b"
                           autocomplete="off">
                    <button type="button"
                            class="btn shrink-0"
                            data-variant="ghost"
                            data-size="xs"
                            data-color-clear="branding-card-bg-dark"
                            data-default-picker="#171717">
                        ${localizer.localize("admin.branding.action.clear")}
                    </button>
                </div>
            </div>
        </div>
    </div>

    <div class="border-t pt-5 space-y-4">
        <div class="space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.branding.section.radius.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.branding.section.radius.description")}</p>
        </div>

        <div class="space-y-2 max-w-xs">
            <label for="branding-border-radius" class="label">${localizer.localize("admin.branding.field.borderRadius")}</label>
            <select id="branding-border-radius" name="borderRadius" class="select w-full">
                <option value="" selected="${branding.borderRadius() == null}">${localizer.localize("admin.branding.radius.default")}</option>
                <option value="sharp" selected="${"sharp".equals(branding.borderRadius())}">${localizer.localize("admin.branding.radius.sharp")}</option>
                <option value="sm" selected="${"sm".equals(branding.borderRadius())}">${localizer.localize("admin.branding.radius.sm")}</option>
                <option value="md" selected="${"md".equals(branding.borderRadius())}">${localizer.localize("admin.branding.radius.md")}</option>
                <option value="lg" selected="${"lg".equals(branding.borderRadius())}">${localizer.localize("admin.branding.radius.lg")}</option>
                <option value="xl" selected="${"xl".equals(branding.borderRadius())}">${localizer.localize("admin.branding.radius.xl")}</option>
            </select>
        </div>
    </div>

    <div class="border-t pt-5 flex flex-wrap items-center justify-between gap-3">
        <button type="button"
                class="btn"
                data-variant="outline"
                hx-post="/admin/realms/${realm.name()}/branding/reset"
                hx-target="#realm-branding-form"
                hx-swap="outerHTML"
                hx-confirm="${localizer.text("admin.branding.confirm.reset")}">
            @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start")
            <span>${localizer.localize("admin.branding.action.reset")}</span>
        </button>

        <button type="submit" class="btn" data-variant="primary">
            ${localizer.localize("common.save")}
        </button>
    </div>
</form>
