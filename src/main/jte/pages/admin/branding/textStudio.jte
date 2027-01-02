@import java.util.List
@import java.util.Map
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.branding.domain.BrandingTextOverrides
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.LogoPosition
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Page
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig.Widget
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmBranding branding
@param BrandingThemeConfig effectiveTheme
@param String effectiveThemeJson
@param String fontsJson
@param String brandDisplayName
@param String initialLocale
@param List<String> supportedLocales
@param Map<String, List<String>> studioScreenFields
@param List<String> allowedVariables
@param String initialOverridesJson
@param String defaultMessagesJson
@param String schemaJson
@param String studioErrorMessage = null

!{
    Widget widget = effectiveTheme.widget();
    Page page = effectiveTheme.page();
    boolean readOnly = layout.readOnly();
    int initialTotalOverrides = branding != null && branding.textOverrides() != null
            ? branding.textOverrides().totalOverrideCount()
            : 0;
}

@template.layout.studio(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.branding.textStudio.title"),
    studioScript = "/js/text-studio.js",
    head = @`
        @if(realm.enabled())
            <link rel="stylesheet" href="/realms/${realm.name()}/branding/theme.css${branding != null && branding.updatedAt() != null ? "?v=" + branding.updatedAt().toEpochMilli() : ""}">
        @endif
    `,
    content = @`
        <div id="branding-text-studio"
             class="flex-1 min-h-0 flex flex-col overflow-hidden bg-background text-foreground"
             data-realm-name="${realm.name()}"
             data-realm-display-name="${brandDisplayName}"
             data-save-url="/admin/realms/${realm.name()}/branding/text-studio"
             data-csrf-header="${layout.csrfHeaderName()}"
             data-csrf-token="${layout.csrfToken()}"
             data-read-only="${readOnly ? "true" : "false"}"
             data-initial-locale="${initialLocale}"
             data-initial-overrides="${initialOverridesJson}"
             data-default-messages="${defaultMessagesJson}"
             data-schema="${schemaJson}"
             data-effective-theme="${effectiveThemeJson}"
             data-fonts="${fontsJson}"
             data-logo-url="${widget.logoUrl() != null ? widget.logoUrl() : ""}"
             data-msg-live="${localizer.text("admin.branding.studio.status.live")}"
             data-msg-unsaved="${localizer.text("admin.branding.studio.status.unsaved")}"
             data-msg-saving="${localizer.text("admin.branding.studio.status.saving")}"
             data-msg-saved="${localizer.text("admin.branding.textStudio.toast.saved")}"
             data-msg-discarded="${localizer.text("admin.branding.textStudio.toast.discarded")}"
             data-msg-reset-all="${localizer.text("admin.branding.textStudio.toast.resetAll")}"
             data-msg-reset-screen="${localizer.text("admin.branding.textStudio.toast.resetScreen")}"
             data-msg-save-error="${localizer.text("admin.branding.textStudio.toast.saveError")}"
             data-msg-token-copied="${localizer.text("admin.branding.textStudio.toast.tokenCopied")}"
             data-msg-scope-hint="${localizer.text("admin.branding.textStudio.scopeHint")}"
             data-msg-json-description="${localizer.text("admin.branding.textStudio.json.description")}"
             data-msg-total-overrides="${localizer.text("admin.branding.textStudio.nav.totalOverrides")}"
             data-msg-default-copy="${localizer.text("admin.branding.textStudio.nav.defaultCopy")}"
             data-msg-err-syntax="${localizer.text("admin.branding.textStudio.json.error.syntax")}"
             data-msg-err-not-object="${localizer.text("admin.branding.textStudio.json.error.notObject")}"
             data-msg-err-unknown-key="${localizer.text("admin.branding.textStudio.json.error.unknownKey")}"
             data-msg-err-not-string="${localizer.text("admin.branding.textStudio.json.error.notString")}"
             data-msg-err-too-long="${localizer.text("admin.branding.textStudio.json.error.tooLong")}"
             data-msg-err-control-chars="${localizer.text("admin.branding.textStudio.json.error.controlChars")}">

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
                    <h1 class="text-sm font-semibold tracking-tight truncate">${localizer.localize("admin.branding.textStudio.title")}</h1>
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

                    @if(!readOnly)
                        <button type="button"
                                class="btn"
                                data-variant="ghost"
                                data-text-reset-all-open
                                aria-label="${localizer.text("admin.branding.textStudio.action.resetAll")}"
                                title="${localizer.text("admin.branding.textStudio.action.resetAll")}">
                            @template.tag.icon(name = "rotate-ccw", dataIcon = "inline-start")
                            <span class="hidden 2xl:inline">${localizer.localize("admin.branding.textStudio.action.resetAll")}</span>
                        </button>

                        <button type="button"
                                class="btn"
                                data-variant="outline"
                                data-studio-discard
                                disabled>
                            ${localizer.localize("admin.branding.studio.action.discard")}
                        </button>

                        <button type="submit"
                                form="branding-text-studio-save-form"
                                class="btn"
                                data-variant="primary"
                                data-studio-save
                                disabled>
                            ${localizer.localize("admin.branding.textStudio.action.save")}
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
                <%-- Left Sidebar: Languages --%>
                <aside class="w-60 shrink-0 border-r border-border bg-background flex flex-col overflow-y-auto p-3 space-y-4"
                       aria-label="${localizer.text("admin.branding.textStudio.nav.label")}">
                    <div class="space-y-2.5">
                        <p class="px-2 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                            ${localizer.localize("admin.branding.textStudio.nav.languages")}
                        </p>
                        <div class="relative">
                            <input type="search"
                                   class="input w-full text-sm"
                                   data-text-locale-search
                                   placeholder="${localizer.text("admin.branding.textStudio.nav.searchPlaceholder")}"
                                   aria-label="${localizer.text("admin.branding.textStudio.nav.searchPlaceholder")}"
                                   autocomplete="off">
                        </div>
                    </div>

                    <div role="tablist"
                         aria-orientation="vertical"
                         aria-label="${localizer.text("admin.branding.textStudio.nav.languages")}"
                         class="flex flex-col gap-1 flex-1 min-h-0">
                        @for(String localeCode : supportedLocales)
                            !{
                                String localeLabel = localizer.text("admin.branding.textStudio.locale." + localeCode);
                                boolean isSelected = localeCode.equals(initialLocale);
                                int localeCount = branding != null && branding.textOverrides() != null
                                        ? branding.textOverrides().countForLocale(localeCode)
                                        : 0;
                            }
                            <button type="button"
                                    role="tab"
                                    id="text-studio-locale-${localeCode}"
                                    aria-selected="${isSelected ? "true" : "false"}"
                                    data-text-locale="${localeCode}"
                                    data-text-locale-search-term="${localeLabel} ${localeCode}"
                                    class="studio-nav-tab justify-between">
                                <span class="flex items-center gap-2 min-w-0">
                                    <span class="truncate">${localeLabel}</span>
                                    <span class="font-mono text-xs text-muted-foreground shrink-0">${localeCode}</span>
                                </span>
                                <span class="badge font-mono text-[11px] tabular-nums shrink-0"
                                      data-variant="${localeCount > 0 ? "secondary" : "outline"}"
                                      data-text-locale-count="${localeCode}">${localeCount}</span>
                            </button>
                        @endfor
                        <p class="px-2 py-4 text-center text-xs text-muted-foreground"
                           data-text-locale-empty
                           hidden>
                            ${localizer.localize("admin.branding.textStudio.nav.noMatch")}
                        </p>
                    </div>

                    <div class="border-t border-border pt-3 space-y-2 shrink-0">
                        <p class="px-2 text-xs text-muted-foreground tabular-nums" data-text-total-summary>
                            @if(initialTotalOverrides > 0)
                                ${localizer.localize("admin.branding.textStudio.nav.totalOverrides", initialTotalOverrides)}
                            @else
                                ${localizer.localize("admin.branding.textStudio.nav.defaultCopy")}
                            @endif
                        </p>
                    </div>
                </aside>

                <%-- Center Live Preview Stage --%>
                <main class="flex-1 min-w-0 overflow-auto bg-muted/40 flex flex-col p-6"
                      aria-label="${localizer.text("admin.branding.preview.title")}">
                    <div class="studio-viewport-frame" data-studio-viewport-frame data-viewport="desktop">
                        <div class="text-studio-tab-bar" title="${localizer.text("admin.branding.textStudio.preview.tabTitle")}">
                            @template.tag.icon(name = "globe", className = "size-3.5 shrink-0")
                            <span class="truncate font-medium text-foreground" data-text-page-title>${brandDisplayName}</span>
                        </div>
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

                <%-- Right Inspector: Text Editor --%>
                <aside class="w-96 shrink-0 border-l border-border bg-background flex flex-col overflow-hidden"
                       aria-label="${localizer.text("admin.branding.textStudio.inspector.label")}">
                    <div class="shrink-0 border-b border-border px-4 py-3 space-y-2">
                        <div class="flex items-center justify-between gap-2">
                            <h2 class="text-sm font-semibold text-foreground truncate" data-text-inspector-title>
                                ${localizer.localize("admin.branding.studio.screen.login")}
                            </h2>
                            <div class="inline-flex items-center gap-1 shrink-0"
                                 role="group"
                                 aria-label="${localizer.text("admin.branding.textStudio.mode.label")}">
                                <button type="button"
                                        class="btn"
                                        data-variant="primary"
                                        data-size="xs"
                                        data-text-mode="fields"
                                        aria-pressed="true">
                                    @template.tag.icon(name = "sliders-horizontal", className = "size-3 shrink-0", dataIcon = "inline-start")
                                    <span>${localizer.localize("admin.branding.textStudio.mode.fields")}</span>
                                </button>
                                <button type="button"
                                        class="btn"
                                        data-variant="outline"
                                        data-size="xs"
                                        data-text-mode="json"
                                        aria-pressed="false">
                                    @template.tag.icon(name = "braces", className = "size-3 shrink-0", dataIcon = "inline-start")
                                    <span>${localizer.localize("admin.branding.textStudio.mode.json")}</span>
                                </button>
                            </div>
                        </div>
                        <p class="text-xs text-muted-foreground truncate" data-text-scope-hint>
                            ${localizer.localize("admin.branding.textStudio.scopeHint", localizer.text("admin.branding.textStudio.locale." + initialLocale), initialLocale, localizer.text("admin.branding.studio.screen.login"))}
                        </p>
                    </div>

                    <div class="flex-1 min-h-0 overflow-y-auto p-4">
                        <%-- Mode 1: Structured Fields --%>
                        <div data-text-mode-panel="fields" class="space-y-4">
                            @for(Map.Entry<String, List<String>> screenEntry : studioScreenFields.entrySet())
                                !{
                                    String screenKey = screenEntry.getKey();
                                    List<String> fields = screenEntry.getValue();
                                    boolean isDefaultScreen = "login".equals(screenKey);
                                }
                                <div data-text-fields-screen="${screenKey}"
                                     class="space-y-4"
                                     hidden="${!isDefaultScreen}">
                                    @for(String fieldKey : fields)
                                        !{
                                            String labelKey = "admin.branding.textStudio.field." + fieldKey;
                                            String inputId = "text-field-" + screenKey + "-" + fieldKey;
                                        }
                                        <div class="space-y-1.5"
                                             data-text-field-row="${fieldKey}"
                                             data-customized="false">
                                            <div class="flex items-center justify-between gap-2">
                                                <label for="${inputId}" class="label text-xs font-medium text-foreground flex items-center gap-1.5 min-w-0">
                                                    <span class="truncate">${localizer.localize(labelKey)}</span>
                                                    <span class="text-studio-custom-dot" data-text-custom-dot hidden aria-hidden="true"></span>
                                                </label>
                                                <div class="flex items-center gap-1 shrink-0">
                                                    <code class="font-mono text-xs text-muted-foreground">${fieldKey}</code>
                                                    @if(!readOnly)
                                                        <button type="button"
                                                                class="btn"
                                                                data-variant="ghost"
                                                                data-size="icon-xs"
                                                                data-text-clear-field="${fieldKey}"
                                                                aria-label="${localizer.text("admin.branding.textStudio.action.clearField", localizer.text(labelKey))}"
                                                                title="${localizer.text("admin.branding.action.clear")}"
                                                                hidden>
                                                            @template.tag.icon(name = "close", className = "size-3 shrink-0")
                                                        </button>
                                                    @endif
                                                </div>
                                            </div>
                                            <input id="${inputId}"
                                                   type="text"
                                                   class="input w-full text-sm"
                                                   maxlength="${BrandingTextOverrides.MAX_VALUE_LENGTH}"
                                                   data-text-input-screen="${screenKey}"
                                                   data-text-input-field="${fieldKey}"
                                                   autocomplete="off"
                                                   readonly="${readOnly}">
                                        </div>
                                    @endfor
                                </div>
                            @endfor
                        </div>

                        <%-- Mode 2: Raw Screen JSON --%>
                        <div data-text-mode-panel="json" class="space-y-3" hidden>
                            <div class="flex items-start justify-between gap-2">
                                <p class="text-xs text-muted-foreground" data-text-json-description>
                                    ${localizer.localize("admin.branding.textStudio.json.description", localizer.text("admin.branding.textStudio.locale." + initialLocale), initialLocale, localizer.text("admin.branding.studio.screen.login"))}
                                </p>
                                @if(!readOnly)
                                    <button type="button"
                                            class="btn shrink-0"
                                            data-variant="outline"
                                            data-size="xs"
                                            data-text-format-json>
                                        ${localizer.localize("admin.branding.textStudio.action.formatJson")}
                                    </button>
                                @endif
                            </div>

                            <div class="space-y-1.5">
                                <label for="text-studio-json-editor" class="sr-only">
                                    ${localizer.localize("admin.branding.textStudio.json.label")}
                                </label>
                                <textarea id="text-studio-json-editor"
                                          class="textarea text-studio-json-textarea"
                                          data-text-json-editor
                                          spellcheck="false"
                                          aria-invalid="false"
                                          readonly="${readOnly}">{}</textarea>
                            </div>

                            <div role="alert"
                                 class="alert"
                                 data-variant="destructive"
                                 data-text-json-error
                                 hidden>
                                @template.tag.icon(name = "alert-circle")
                                <section data-text-json-error-text></section>
                            </div>

                            <div class="space-y-1 border-t border-border pt-3">
                                <p class="text-[11px] font-medium text-muted-foreground">
                                    ${localizer.localize("admin.branding.textStudio.json.allowedKeys")}
                                </p>
                                <p class="font-mono text-[11px] text-muted-foreground break-words leading-relaxed"
                                   data-text-json-allowed-keys></p>
                            </div>
                        </div>
                    </div>

                    <%-- Right Inspector Footer: Variables & Screen Reset --%>
                    <div class="shrink-0 border-t border-border bg-muted/20 px-4 py-3 space-y-2.5">
                        <div class="space-y-1.5">
                            <div class="flex items-center justify-between gap-2">
                                <p class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    ${localizer.localize("admin.branding.textStudio.variables.title")}
                                </p>
                            </div>
                            <p class="text-[11px] text-muted-foreground">
                                ${localizer.localize("admin.branding.textStudio.variables.hint")}
                            </p>
                            <div class="flex flex-wrap gap-1.5">
                                @for(String variableName : allowedVariables)
                                    !{
                                        String token = "${" + variableName + "}";
                                    }
                                    <button type="button"
                                            class="btn font-mono text-[11px]"
                                            data-variant="outline"
                                            data-size="xs"
                                            data-text-var-token="${token}">
                                        ${token}
                                    </button>
                                @endfor
                            </div>
                        </div>

                        @if(!readOnly)
                            <div class="border-t border-border pt-2.5">
                                <button type="button"
                                        class="btn w-full justify-center"
                                        data-variant="ghost"
                                        data-size="sm"
                                        data-text-reset-screen
                                        disabled>
                                    @template.tag.icon(name = "rotate-ccw", dataIcon = "inline-start")
                                    <span>${localizer.localize("admin.branding.textStudio.action.resetScreen")}</span>
                                </button>
                            </div>
                        @endif
                    </div>
                </aside>
            </div>

            <%-- Progressive Fallback Save Form --%>
            <form id="branding-text-studio-save-form"
                  method="post"
                  action="/admin/realms/${realm.name()}/branding/text-studio"
                  class="hidden">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <input type="hidden" name="textOverridesJson" data-studio-json-input value="${initialOverridesJson}">
            </form>

            <%-- Reset All Overrides Confirmation Dialog --%>
            @if(!readOnly)
                <dialog id="text-studio-reset-dialog"
                        class="dialog"
                        aria-labelledby="text-studio-reset-dialog-title"
                        aria-describedby="text-studio-reset-dialog-desc">
                    <div>
                        <header>
                            <h2 id="text-studio-reset-dialog-title">${localizer.localize("admin.branding.textStudio.resetDialog.title")}</h2>
                            <p id="text-studio-reset-dialog-desc">${localizer.localize("admin.branding.textStudio.resetDialog.description")}</p>
                        </header>
                        <footer>
                            <button type="button" class="btn" data-variant="outline" data-text-reset-cancel>
                                ${localizer.localize("common.cancel")}
                            </button>
                            <button type="button" class="btn" data-variant="destructive" data-text-reset-confirm>
                                ${localizer.localize("admin.branding.textStudio.resetDialog.confirm")}
                            </button>
                        </footer>
                    </div>
                </dialog>
            @endif
        </div>
    `
)
