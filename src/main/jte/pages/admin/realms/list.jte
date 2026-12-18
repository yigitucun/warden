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
    content = @`
        <div class="space-y-6">
            <div class="flex items-center justify-between gap-4">
                <div>
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.realms.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.realms.description")}</p>
                </div>
                <a href="/admin/realms/new" class="btn" data-variant="primary">
                    @template.tag.icon(name = "plus")
                    <span>${localizer.localize("admin.realms.action.create")}</span>
                </a>
            </div>

            <div class="rounded-xl border border-border bg-card overflow-hidden">
                @if(realms.isEmpty())
                    <div class="p-8 text-center text-sm text-muted-foreground">
                        ${localizer.localize("admin.realms.empty")}
                    </div>
                @else
                    <div class="table-container">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="px-4 text-left">${localizer.localize("admin.realms.table.realm")}</th>
                                    <th scope="col" class="px-4 text-left">${localizer.localize("admin.realms.table.slug")}</th>
                                    <th scope="col" class="px-4 text-left">${localizer.localize("admin.realms.table.status")}</th>
                                    <th scope="col" class="px-4 text-right">${localizer.localize("admin.realms.table.createdAt")}</th>
                                    <th scope="col" class="px-4 text-right">${localizer.localize("admin.realms.table.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(Realm realm : realms)
                                    @template.pages.admin.realms.row(localizer = localizer, layout = layout, realm = realm)
                                @endfor
                            </tbody>
                        </table>
                    </div>
                @endif
            </div>
        </div>
    `
)
