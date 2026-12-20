@import java.util.List
@import java.util.Map
@import java.util.UUID
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProviderPreset
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<IdentityProviderPreset> presets
@param Map<String, UUID> configuredPresets = Map.of()

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.idp.catalog.title"),
    content = @`
        <div class="w-full max-w-5xl mx-auto space-y-6">
            <div class="space-y-2">
                <a href="/admin/realms/${realm.name()}/identity-providers" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.idp.action.backToList")}</span>
                </a>
                <div class="space-y-1">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.idp.catalog.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.idp.catalog.description", realm.name())}</p>
                </div>
            </div>

            <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                @for(IdentityProviderPreset preset : presets)
                    !{UUID configuredId = !preset.isGeneric() ? configuredPresets.get(preset.key()) : null;}
                    !{boolean alreadyConfigured = configuredId != null;}
                    !{String cardHref = alreadyConfigured
                        ? "/admin/realms/" + realm.name() + "/identity-providers/" + configuredId
                        : "/admin/realms/" + realm.name() + "/identity-providers/new?preset=" + preset.key();}
                    <a href="${cardHref}"
                       class="group rounded-xl border bg-card p-5 flex flex-col justify-between gap-4 hover:border-foreground/30 hover:bg-accent/30 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                        <div class="space-y-3">
                            <div class="flex items-start justify-between gap-2">
                                <div class="size-10 rounded-lg border bg-card flex items-center justify-center shrink-0">
                                    @template.tag.icon(name = preset.iconName(), className = "size-5 shrink-0")
                                </div>
                                <div class="flex flex-wrap items-center justify-end gap-1.5">
                                    @if(alreadyConfigured)
                                        <span class="badge" data-variant="outline">${localizer.localize("admin.idp.catalog.configured")}</span>
                                    @endif
                                    <span class="badge font-mono" data-variant="secondary">${preset.protocol().name()}</span>
                                </div>
                            </div>
                            <div class="space-y-1">
                                <h2 class="text-base font-semibold tracking-tight text-foreground group-hover:underline">
                                    ${preset.defaultDisplayName()}
                                </h2>
                                <p class="text-xs text-muted-foreground leading-relaxed">
                                    ${localizer.localize(preset.descriptionKey())}
                                </p>
                            </div>
                        </div>
                        <div class="pt-2 border-t flex items-center justify-between text-xs font-medium">
                            @if(alreadyConfigured)
                                <span class="text-primary group-hover:underline">${localizer.localize("admin.idp.catalog.manage")} &rarr;</span>
                            @else
                                <span class="text-muted-foreground group-hover:text-foreground transition-colors">${localizer.localize("admin.idp.catalog.configure")} &rarr;</span>
                            @endif
                        </div>
                    </a>
                @endfor
            </div>
        </div>
    `
)
