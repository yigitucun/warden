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
            <h2 id="branding-identity-hub-heading" class="card-title">
                ${localizer.localize("admin.branding.hub.identity.title")}
            </h2>
            <p class="card-description">
                ${localizer.localize("admin.branding.section.identity.description")}
            </p>
            <div class="card-action">
                @template.tag.statusBadge(
                    variant = branding.isCustomized() ? "info" : "neutral",
                    label = @`${localizer.localize(branding.isCustomized() ? "admin.branding.hub.status.customized" : "admin.branding.hub.status.default")}`
                )
            </div>
        </header>

        <section class="space-y-6">
            @if(brandingErrorMessage != null)
                <div role="alert" class="alert" data-variant="destructive" data-branding-error="true">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section data-branding-error-message>${brandingErrorMessage}</section>
                </div>
            @endif

            <div class="grid gap-4 md:grid-cols-2">
                <div class="space-y-2">
                    <label for="branding-display-name" class="label">${localizer.localize("admin.branding.field.displayName")}</label>
                    <input id="branding-display-name"
                           name="displayName"
                           type="text"
                           maxlength="${RealmBranding.MAX_DISPLAY_NAME_LENGTH}"
                           value="${branding.displayName() != null ? branding.displayName() : ""}"
                           class="input w-full"
                           placeholder="${localizer.text("admin.branding.field.displayNamePlaceholder")}"
                           autocomplete="off"
                           readonly="${layout.readOnly()}">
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
                           autocomplete="off"
                           readonly="${layout.readOnly()}">
                </div>
            </div>

            <div class="space-y-4 border-t border-border pt-5">
                <div class="space-y-0.5">
                    <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.branding.hub.identity.assetsTitle")}</h3>
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.field.assetUrlHelp")}</p>
                </div>

                <div class="grid gap-4 md:grid-cols-3">
                    <div class="space-y-2">
                        <label for="branding-logo-url" class="label">${localizer.localize("admin.branding.field.logoUrl")}</label>
                        <input id="branding-logo-url"
                               name="logoUrl"
                               type="text"
                               value="${branding.logoUrl() != null ? branding.logoUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="${localizer.text("admin.branding.field.logoUrlPlaceholder")}"
                               autocomplete="off"
                               readonly="${layout.readOnly()}">
                    </div>
                    <div class="space-y-2">
                        <label for="branding-logo-dark-url" class="label">${localizer.localize("admin.branding.field.logoDarkUrl")}</label>
                        <input id="branding-logo-dark-url"
                               name="logoDarkUrl"
                               type="text"
                               value="${branding.logoDarkUrl() != null ? branding.logoDarkUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="${localizer.text("admin.branding.field.logoDarkUrlPlaceholder")}"
                               autocomplete="off"
                               readonly="${layout.readOnly()}">
                    </div>
                    <div class="space-y-2">
                        <label for="branding-favicon-url" class="label">${localizer.localize("admin.branding.field.faviconUrl")}</label>
                        <input id="branding-favicon-url"
                               name="faviconUrl"
                               type="text"
                               value="${branding.faviconUrl() != null ? branding.faviconUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="${localizer.text("admin.branding.field.faviconUrlPlaceholder")}"
                               autocomplete="off"
                               readonly="${layout.readOnly()}">
                    </div>
                </div>
            </div>

            <div class="space-y-4 border-t border-border pt-5">
                <div class="space-y-0.5">
                    <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.branding.hub.identity.legalTitle")}</h3>
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.branding.hub.identity.legalDescription")}</p>
                </div>

                <div class="grid gap-4 md:grid-cols-3">
                    <div class="space-y-2">
                        <label for="branding-support-url" class="label">${localizer.localize("admin.branding.field.supportUrl")}</label>
                        <input id="branding-support-url"
                               name="supportUrl"
                               type="text"
                               value="${branding.supportUrl() != null ? branding.supportUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="https://... / mailto:..."
                               autocomplete="off"
                               readonly="${layout.readOnly()}">
                    </div>
                    <div class="space-y-2">
                        <label for="branding-privacy-url" class="label">${localizer.localize("admin.branding.field.privacyUrl")}</label>
                        <input id="branding-privacy-url"
                               name="privacyUrl"
                               type="text"
                               value="${branding.privacyUrl() != null ? branding.privacyUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="https://example.com/privacy"
                               autocomplete="off"
                               readonly="${layout.readOnly()}">
                    </div>
                    <div class="space-y-2">
                        <label for="branding-terms-url" class="label">${localizer.localize("admin.branding.field.termsUrl")}</label>
                        <input id="branding-terms-url"
                               name="termsUrl"
                               type="text"
                               value="${branding.termsUrl() != null ? branding.termsUrl() : ""}"
                               class="input w-full font-mono text-xs"
                               placeholder="https://example.com/terms"
                               autocomplete="off"
                               readonly="${layout.readOnly()}">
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
