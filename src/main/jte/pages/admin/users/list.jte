@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<User> users

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.users.title"),
    content = @`
        <div class="space-y-6">
            <div class="flex items-center justify-between gap-4">
                <div>
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.users.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.description", realm.name())}</p>
                </div>
                <a href="/admin/realms/${realm.name()}/users/new" class="btn" data-variant="primary">
                    @template.tag.icon(name = "plus")
                    <span>${localizer.localize("admin.users.action.create")}</span>
                </a>
            </div>

            <div class="rounded-xl border border-border bg-card overflow-hidden">
                @if(users.isEmpty())
                    <div class="p-8 text-center text-sm text-muted-foreground">
                        ${localizer.localize("admin.users.empty")}
                    </div>
                @else
                    <div class="table-container">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="px-4 text-left">${localizer.localize("admin.users.table.user")}</th>
                                    <th scope="col" class="px-4 text-left">${localizer.localize("admin.users.table.email")}</th>
                                    <th scope="col" class="px-4 text-left">${localizer.localize("admin.users.table.status")}</th>
                                    <th scope="col" class="px-4 text-right">${localizer.localize("admin.users.table.createdAt")}</th>
                                    <th scope="col" class="px-4 text-right">${localizer.localize("admin.users.table.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(User user : users)
                                    @template.pages.admin.users.row(
                                        localizer = localizer,
                                        layout = layout,
                                        realm = realm,
                                        user = user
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
