@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.branding.domain.BrandingJsonCodec
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig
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
    String activeFontName = resolvedTheme.fonts().fontFamily().displayName();
    String activeLayoutKey = "admin.branding.studio.layout." + resolvedTheme.page().pageLayout().cssValue();
    int textOverrideCount = branding != null && branding.textOverrides() != null
            ? branding.textOverrides().totalOverrideCount()
            : 0;
    int customizedLocaleCount = branding != null && branding.textOverrides() != null
            ? branding.textOverrides().locales().size()
            : 0;
}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.branding.title"),
    includeBrandingHub = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.branding.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.branding.description", realm.name())}</p>
                </div>
                <a href="/realms/${realm.name()}/login"
                   target="_blank"
                   rel="noopener noreferrer"
                   class="btn shrink-0 self-start sm:self-auto"
                   data-variant="outline">
                    <span>${localizer.localize("admin.branding.hub.tryLiveLogin")}</span>
                    @template.tag.icon(name = "external-link", dataIcon = "inline-end")
                </a>
            </div>

            <%-- Top Card: Auth0-Style Quick Branding --%>
            <section aria-labelledby="branding-quick-hub-heading">
                @template.pages.admin.branding.brandingForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    branding = branding,
                    effectiveTheme = resolvedTheme,
                    effectiveThemeJson = resolvedThemeJson,
                    fontsJson = resolvedFontsJson,
                    submittedPrimaryColor = submittedPrimaryColor,
                    submittedPageBackground = submittedPageBackground,
                    brandingErrorMessage = brandingErrorMessage,
                    brandingStatusMessage = brandingStatusMessage
                )
            </section>

            <%-- Bottom Section: Universal Login Studios --%>
            <section class="space-y-3" aria-labelledby="branding-studio-hub-heading">
                <div class="space-y-0.5">
                    <h2 id="branding-studio-hub-heading" class="text-base font-semibold tracking-tight text-foreground">
                        ${localizer.localize("admin.branding.hub.studioSection.title")}
                    </h2>
                    <p class="text-sm text-muted-foreground">
                        ${localizer.localize("admin.branding.hub.studioSection.description")}
                    </p>
                </div>

                <div class="grid gap-4 md:grid-cols-2">
                    <a href="/admin/realms/${realm.name()}/branding/theme-studio"
                       hx-boost="false"
                       class="card group transition-colors hover:bg-muted/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                        <header>
                            <div class="flex items-center gap-2.5">
                                @template.tag.icon(name = "palette", className = "size-4 shrink-0 text-foreground")
                                <h3 class="card-title">${localizer.localize("admin.branding.hub.themeStudio.title")}</h3>
                            </div>
                            <p class="card-description">${localizer.localize("admin.branding.hub.themeStudio.description")}</p>
                            <span class="card-action text-muted-foreground transition-transform group-hover:translate-x-0.5" aria-hidden="true">
                                @template.tag.icon(name = "chevron-right", className = "size-4 shrink-0")
                            </span>
                        </header>
                        <section id="branding-theme-studio-badges" class="mt-auto flex flex-wrap items-center gap-2 pt-1">
                            <span class="badge" data-variant="secondary">
                                ${localizer.localize("admin.branding.hub.summary.font", activeFontName)}
                            </span>
                            <span class="badge" data-variant="outline">
                                ${localizer.localize("admin.branding.hub.summary.layout", localizer.text(activeLayoutKey))}
                            </span>
                        </section>
                    </a>

                    <a href="/admin/realms/${realm.name()}/branding/text-studio"
                       hx-boost="false"
                       class="card group transition-colors hover:bg-muted/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                        <header>
                            <div class="flex items-center gap-2.5">
                                @template.tag.icon(name = "languages", className = "size-4 shrink-0 text-foreground")
                                <h3 class="card-title">${localizer.localize("admin.branding.hub.textStudio.title")}</h3>
                            </div>
                            <p class="card-description">${localizer.localize("admin.branding.hub.textStudio.description")}</p>
                            <span class="card-action text-muted-foreground transition-transform group-hover:translate-x-0.5" aria-hidden="true">
                                @template.tag.icon(name = "chevron-right", className = "size-4 shrink-0")
                            </span>
                        </header>
                        <section id="branding-text-studio-badges" class="mt-auto flex flex-wrap items-center gap-2 pt-1">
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
                    </a>
                </div>
            </section>
        </div>
    `
)
