@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client

<tr id="client-row-${client.id().toString()}">
    <td class="text-left">
        <div class="flex flex-col gap-0.5 min-w-0">
            <a href="/admin/realms/${realm.name()}/clients/${client.id().toString()}" class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs">
                ${client.clientName()}
            </a>
            <span class="font-mono text-xs text-muted-foreground max-w-[16rem] truncate">${client.clientId()}</span>
        </div>
    </td>
    <td class="text-left whitespace-nowrap">
        @if(client.isPublic())
            <span class="badge" data-variant="secondary">${localizer.localize("admin.clients.type.public")}</span>
        @else
            <span class="badge" data-variant="outline">${localizer.localize("admin.clients.type.confidential")}</span>
        @endif
    </td>
    <td class="text-left whitespace-normal">
        <div class="flex flex-wrap gap-1.5">
            @for(String grant : client.grantTypes())
                <span class="badge font-mono" data-variant="secondary">${grant}</span>
            @endfor
        </div>
    </td>
    <td class="text-left whitespace-nowrap">
        @if(client.enabled())
            <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
        @else
            <span class="badge" data-variant="destructive">${localizer.localize("common.disabled")}</span>
        @endif
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap">
        ${AdminLayoutModel.formatTimestamp(client.createdAt())}
    </td>
    <td class="text-right whitespace-nowrap">
        <div class="inline-flex items-center justify-end gap-2">
            <form method="post"
                  action="/admin/realms/${realm.name()}/clients/${client.id().toString()}/status"
                  hx-post="/admin/realms/${realm.name()}/clients/${client.id().toString()}/status"
                  hx-target="#client-row-${client.id().toString()}"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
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
