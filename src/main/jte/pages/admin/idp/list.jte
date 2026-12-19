@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.idp.domain.IdentityProviderType
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<IdentityProvider> providers
@param List<IdentityProviderType> availableTypes

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.idp.title"),
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.idp.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.idp.description", realm.name())}</p>
                </div>
                @if(!availableTypes.isEmpty())
                    <a href="/admin/realms/${realm.name()}/identity-providers/new" class="btn shrink-0 self-start sm:self-auto" data-variant="primary">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.idp.action.add")}</span>
                    </a>
                @endif
            </div>

            @if(providers.isEmpty())
                @template.components.empty_state(
                    iconName = "link-2",
                    title = localizer.text("admin.idp.empty.title"),
                    description = localizer.text("admin.idp.empty.description"),
                    action = @`
                        <div class="flex flex-wrap items-center justify-center gap-2">
                            <a href="/admin/realms/${realm.name()}/identity-providers/new?type=GOOGLE" class="btn" data-variant="outline">
                                @template.tag.icon(name = "google", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.idp.action.addGoogle")}</span>
                            </a>
                            <a href="/admin/realms/${realm.name()}/identity-providers/new?type=GITHUB" class="btn" data-variant="outline">
                                @template.tag.icon(name = "github", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.idp.action.addGitHub")}</span>
                            </a>
                        </div>
                    `
                )
            @else
                <div class="rounded-xl border bg-card overflow-hidden">
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.idp.table.provider")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.idp.table.type")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.idp.table.clientId")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.idp.table.autoCreate")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.idp.table.status")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.idp.table.createdAt")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.idp.table.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(IdentityProvider provider : providers)
                                    @template.pages.admin.idp.row(
                                        localizer = localizer,
                                        layout = layout,
                                        realm = realm,
                                        provider = provider
                                    )
                                @endfor
                            </tbody>
                        </table>
                    </div>
                </div>
            @endif
        </div>
    `
)
