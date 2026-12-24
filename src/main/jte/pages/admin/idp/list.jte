@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<IdentityProvider> providers

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.idp.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.idp.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.idp.description", realm.name())}</p>
                </div>
                <a href="/admin/realms/${realm.name()}/identity-providers/new" class="btn shrink-0 self-start sm:self-auto" data-variant="primary">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.idp.action.add")}</span>
                </a>
            </div>

            @if(providers.isEmpty())
                @template.components.empty_state(
                    iconName = "link-2",
                    title = localizer.text("admin.idp.empty.title"),
                    description = localizer.text("admin.idp.empty.description"),
                    action = @`
                        <a href="/admin/realms/${realm.name()}/identity-providers/new" class="btn" data-variant="outline">
                            @template.tag.icon(name = "plus", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.idp.action.add")}</span>
                        </a>
                    `
                )
            @else
                <div class="rounded-xl border bg-card divide-y">
                    @for(IdentityProvider provider : providers)
                        @template.pages.admin.idp.row(
                            localizer = localizer,
                            layout = layout,
                            realm = realm,
                            provider = provider
                        )
                    @endfor
                </div>
            @endif
        </div>
    `
)
