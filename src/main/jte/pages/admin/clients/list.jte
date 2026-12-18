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
            <div class="flex items-center justify-between gap-4">
                <div>
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.clients.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.description", realm.name())}</p>
                </div>
                <a href="/admin/realms/${realm.name()}/clients/new" class="btn" data-variant="primary">
                    @template.tag.icon(name = "plus")
                    <span>${localizer.localize("admin.clients.action.create")}</span>
                </a>
            </div>

            <div class="rounded-xl border border-border bg-card overflow-hidden">
                @if(clients.isEmpty())
                    <div class="p-8 text-center text-sm text-muted-foreground">
                        ${localizer.localize("admin.clients.empty")}
                    </div>
                @else
                    <div class="table-container">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="px-4 text-left">${localizer.localize("admin.clients.table.client")}</th>
                                    <th scope="col" class="px-4 text-left">${localizer.localize("admin.clients.table.type")}</th>
                                    <th scope="col" class="px-4 text-left">${localizer.localize("admin.clients.table.grants")}</th>
                                    <th scope="col" class="px-4 text-left">${localizer.localize("admin.clients.table.status")}</th>
                                    <th scope="col" class="px-4 text-right">${localizer.localize("admin.clients.table.createdAt")}</th>
                                    <th scope="col" class="px-4 text-right">${localizer.localize("admin.clients.table.actions")}</th>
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
                @endif
            </div>
        </div>
    `
)
