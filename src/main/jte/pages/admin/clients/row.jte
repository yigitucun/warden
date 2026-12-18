@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client

<tr id="client-row-${client.id().toString()}">
    <td class="px-4 text-left align-middle">
        <div class="flex flex-col gap-0.5">
            <a href="/admin/realms/${realm.name()}/clients/${client.id().toString()}" class="font-medium text-foreground hover:underline">
                ${client.clientName()}
            </a>
            <span class="font-mono text-xs text-muted-foreground">${client.clientId()}</span>
        </div>
    </td>
    <td class="px-4 text-left align-middle">
        @if(client.isPublic())
            <span class="badge" data-variant="secondary">${localizer.localize("admin.clients.type.public")}</span>
        @else
            <span class="badge" data-variant="outline">${localizer.localize("admin.clients.type.confidential")}</span>
        @endif
    </td>
    <td class="px-4 text-left align-middle">
        <div class="flex flex-wrap gap-1">
            @for(String grant : client.grantTypes())
                <span class="font-mono text-xs text-muted-foreground">${grant}</span>
            @endfor
        </div>
    </td>
    <td class="px-4 text-left align-middle">
        @if(client.enabled())
            <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
        @else
            <span class="badge" data-variant="destructive">${localizer.localize("common.disabled")}</span>
        @endif
    </td>
    <td class="px-4 text-right align-middle text-sm text-muted-foreground tabular-nums">
        ${AdminLayoutModel.formatTimestamp(client.createdAt())}
    </td>
    <td class="px-4 text-right align-middle">
        <div class="inline-flex items-center justify-end gap-2">
            <form method="post"
                  action="/admin/realms/${realm.name()}/clients/${client.id().toString()}/status"
                  hx-post="/admin/realms/${realm.name()}/clients/${client.id().toString()}/status"
                  hx-target="#client-row-${client.id().toString()}"
                  hx-swap="outerHTML"
                  class="inline">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <input type="hidden" name="enabled" value="${!client.enabled()}">
                <input type="hidden" name="view" value="row">
                <button type="submit" class="btn" data-variant="ghost">
                    @if(client.enabled())
                        ${localizer.localize("common.disable")}
                    @else
                        ${localizer.localize("common.enable")}
                    @endif
                </button>
            </form>
            <a href="/admin/realms/${realm.name()}/clients/${client.id().toString()}" class="btn" data-variant="outline">
                ${localizer.localize("common.edit")}
            </a>
        </div>
    </td>
</tr>
