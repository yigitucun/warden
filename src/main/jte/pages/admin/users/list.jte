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
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.users.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.description", realm.name())}</p>
                </div>
                <a href="/admin/realms/${realm.name()}/users/new" class="btn shrink-0 self-start sm:self-auto" data-variant="primary">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.users.action.create")}</span>
                </a>
            </div>

            @if(users.isEmpty())
                @template.components.empty_state(
                    iconName = "users",
                    title = localizer.text("admin.users.empty.title"),
                    description = localizer.text("admin.users.empty.description"),
                    action = @`
                        <a href="/admin/realms/${realm.name()}/users/new" class="btn" data-variant="outline">
                            @template.tag.icon(name = "plus", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.users.action.create")}</span>
                        </a>
                    `
                )
            @else
                <div class="rounded-xl border bg-card overflow-hidden">
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.users.table.user")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.users.table.email")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.users.table.status")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.users.table.createdAt")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.users.table.actions")}</th>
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
                </div>
            @endif
        </div>
    `
)
