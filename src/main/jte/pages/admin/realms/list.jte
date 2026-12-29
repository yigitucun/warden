@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param List<Realm> realms

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.realms.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.realms.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.realms.description")}</p>
                </div>
                @if(layout.canManageRealms())
                    <a href="/admin/realms/new" class="btn shrink-0 self-start sm:self-auto" data-variant="primary">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.realms.action.create")}</span>
                    </a>
                @endif
            </div>

            @if(realms.isEmpty())
                @template.components.empty_state(
                    iconName = "realms",
                    title = localizer.text("admin.realms.empty.title"),
                    description = localizer.text("admin.realms.empty.description"),
                    action = layout.canManageRealms() ? @`
                        <a href="/admin/realms/new" class="btn" data-variant="outline">
                            @template.tag.icon(name = "plus", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.realms.action.create")}</span>
                        </a>
                    ` : null
                )
            @else
                <div class="warden-table-card">
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.realms.table.realm")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.realms.table.slug")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.realms.table.status")}</th>
                                    <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.realms.table.createdAt")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.realms.table.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(Realm realm : realms)
                                    @template.pages.admin.realms.row(localizer = localizer, layout = layout, realm = realm)
                                @endfor
                            </tbody>
                        </table>
                    </div>
                </div>
            @endif
        </div>
    `
)
