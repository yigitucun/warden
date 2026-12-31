@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.branding.domain.BrandingThemeConfig
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmBranding branding
@param BrandingThemeConfig effectiveTheme = null
@param String brandingErrorMessage = null
@param String brandingStatusMessage = null

!{
    BrandingThemeConfig resolvedTheme = effectiveTheme != null
            ? effectiveTheme
            : BrandingThemeConfig.resolveEffective(branding);
    String activeFontName = resolvedTheme.fonts().fontFamily().displayName();
    String activeLayoutKey = "admin.branding.studio.layout." + resolvedTheme.page().pageLayout().cssValue();
}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.branding.title"),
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
                        <section class="mt-auto flex flex-wrap items-center gap-2 pt-1">
                            <span class="badge" data-variant="secondary">
                                ${localizer.localize("admin.branding.hub.summary.font", activeFontName)}
                            </span>
                            <span class="badge" data-variant="outline">
                                ${localizer.localize("admin.branding.hub.summary.layout", localizer.text(activeLayoutKey))}
                            </span>
                        </section>
                    </a>

                    <div class="card opacity-85" aria-disabled="true">
                        <header>
                            <div class="flex items-center gap-2.5">
                                @template.tag.icon(name = "languages", className = "size-4 shrink-0 text-muted-foreground")
                                <h3 class="card-title">${localizer.localize("admin.branding.hub.textStudio.title")}</h3>
                            </div>
                            <p class="card-description">${localizer.localize("admin.branding.hub.textStudio.description")}</p>
                            <span class="card-action badge" data-variant="outline">
                                ${localizer.localize("admin.branding.hub.comingSoon")}
                            </span>
                        </header>
                        <section class="mt-auto pt-1">
                            <p class="text-xs text-muted-foreground">
                                ${localizer.localize("admin.branding.hub.textStudio.note")}
                            </p>
                        </section>
                    </div>
                </div>
            </section>

            <section class="space-y-3" aria-labelledby="branding-identity-hub-heading">
                @template.pages.admin.branding.brandingForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    branding = branding,
                    brandingErrorMessage = brandingErrorMessage,
                    brandingStatusMessage = brandingStatusMessage
                )
            </section>
        </div>
    `
)
