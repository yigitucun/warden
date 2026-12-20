@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<Role> roles
@param String statusMessage = null
@param String errorMessage = null

<div id="roles-section" class="space-y-4">
    @if(errorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${errorMessage}</section>
        </div>
    @endif

    @if(statusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${statusMessage}</section>
        </div>
    @endif

    @if(roles.isEmpty())
        @template.components.empty_state(
            iconName = "shield",
            title = localizer.text("admin.roles.empty.title"),
            description = localizer.text("admin.roles.empty.description"),
            action = @`
                <a href="/admin/realms/${realm.name()}/roles/new" class="btn" data-variant="outline">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.roles.action.create")}</span>
                </a>
            `
        )
    @else
        <div class="rounded-xl border bg-card overflow-hidden md:overflow-visible">
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.roles.table.role")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.roles.table.description")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.roles.table.createdAt")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.roles.table.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(Role role : roles)
                            @template.pages.admin.roles.row(
                                localizer = localizer,
                                layout = layout,
                                realm = realm,
                                role = role
                            )
                        @endfor
                    </tbody>
                </table>
            </div>
        </div>
    @endif
</div>
