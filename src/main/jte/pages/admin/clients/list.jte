@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<OAuth2Client> clients

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.clients.title"),
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.clients.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.description", realm.name())}</p>
                </div>
                <a href="/admin/realms/${realm.name()}/clients/new" class="btn shrink-0 self-start sm:self-auto" data-variant="primary">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.clients.action.create")}</span>
                </a>
            </div>

            @if(clients.isEmpty())
                @template.components.empty_state(
                    iconName = "clients",
                    title = localizer.text("admin.clients.empty.title"),
                    description = localizer.text("admin.clients.empty.description"),
                    action = @`
                        <a href="/admin/realms/${realm.name()}/clients/new" class="btn" data-variant="outline">
                            @template.tag.icon(name = "plus", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.clients.action.create")}</span>
                        </a>
                    `
                )
            @else
                <div class="rounded-xl border bg-card overflow-hidden md:overflow-visible">
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.clients.table.client")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.clients.table.type")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.clients.table.grants")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.clients.table.status")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.clients.table.createdAt")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.clients.table.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(OAuth2Client client : clients)
                                    @template.pages.admin.clients.row(
                                        localizer = localizer,
                                        layout = layout,
                                        realm = realm,
                                        client = client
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
