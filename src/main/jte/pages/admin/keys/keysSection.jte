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
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${statusMessage}</section>
        </div>
    @endif

    @if(keys.isEmpty())
        @template.components.empty_state(
            iconName = "keys",
            title = localizer.text("admin.keys.empty.title"),
            description = localizer.text("admin.keys.empty.description"),
            action = @`
                <form method="post"
                      action="/admin/realms/${realm.name()}/keys/rotate"
                      hx-post="/admin/realms/${realm.name()}/keys/rotate"
                      hx-target="#keys-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      hx-disabled-elt="find button[type='submit']">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit" class="btn" data-variant="outline">
                        @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.keys.action.generate")}</span>
                    </button>
                </form>
            `
        )
    @else
        <div class="rounded-xl border bg-card overflow-hidden md:overflow-visible">
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.keys.table.kid")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.keys.table.algorithm")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.keys.table.status")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.keys.table.createdAt")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.keys.table.expiresAt")}</th>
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
