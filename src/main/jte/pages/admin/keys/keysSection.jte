@import java.util.List
@import com.yigitucun.warden.admin.web.AdminKeyView
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<AdminKeyView> keys
@param String statusMessage = null

<div id="keys-section" class="space-y-4">

    @if(keys.isEmpty())
        @template.components.empty_state(
            iconName = "keys",
            title = localizer.text("admin.keys.empty.title"),
            description = localizer.text("admin.keys.empty.description"),
            action = @`
                <button type="button"
                        class="btn"
                        data-variant="outline"
                        data-dialog-open="rotate-key-dialog">
                    @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.keys.action.generate")}</span>
                </button>
            `
        )
    @else
        <div class="warden-table-card">
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.keys.table.kid")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.keys.table.algorithm")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.keys.table.status")}</th>
                            <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.keys.table.createdAt")}</th>
                            <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.keys.table.expiresAt")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.keys.table.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(AdminKeyView key : keys)
                            @template.pages.admin.keys.row(
                                localizer = localizer,
                                layout = layout,
                                realm = realm,
                                key = key
                            )
                        @endfor
                    </tbody>
                </table>
            </div>
        </div>
    @endif
</div>
