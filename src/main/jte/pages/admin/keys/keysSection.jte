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
    @if(statusMessage != null)
        <div role="status" class="alert">
            <section>${statusMessage}</section>
        </div>
    @endif

    <div class="rounded-xl border border-border bg-card overflow-hidden">
        @if(keys.isEmpty())
            <div class="p-8 text-center text-sm text-muted-foreground">
                ${localizer.localize("admin.keys.empty")}
            </div>
        @else
            <div class="table-container">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="px-4 text-left">${localizer.localize("admin.keys.table.kid")}</th>
                            <th scope="col" class="px-4 text-left">${localizer.localize("admin.keys.table.algorithm")}</th>
                            <th scope="col" class="px-4 text-left">${localizer.localize("admin.keys.table.status")}</th>
                            <th scope="col" class="px-4 text-right">${localizer.localize("admin.keys.table.createdAt")}</th>
                            <th scope="col" class="px-4 text-right">${localizer.localize("admin.keys.table.expiresAt")}</th>
                            <th scope="col" class="px-4 text-right">${localizer.localize("admin.keys.table.actions")}</th>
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
        @endif
    </div>
</div>
