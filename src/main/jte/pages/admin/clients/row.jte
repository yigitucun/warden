@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client

!{String clientId = client.id().toString();}
!{String baseUrl = "/admin/realms/" + realm.name() + "/clients/" + clientId;}

<tr id="client-row-${clientId}">
    <td class="text-left">
        <div class="flex flex-col gap-0.5 min-w-0">
            <a href="${baseUrl}" class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs">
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
    <td class="text-left whitespace-normal hidden lg:table-cell">
        <div class="flex flex-wrap gap-1.5">
            @for(String grant : client.grantTypes())
                <span class="badge font-mono" data-variant="secondary">${grant}</span>
            @endfor
        </div>
    </td>
    <td class="text-left whitespace-nowrap">
        @if(client.enabled())
            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
        @else
            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
        @endif
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">
        ${AdminLayoutModel.formatTimestamp(client.createdAt())}
    </td>
    <td class="text-right whitespace-nowrap">
        <div id="client-actions-${clientId}" class="dropdown-menu">
            <button type="button"
                    id="client-actions-${clientId}-trigger"
                    class="btn"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-haspopup="menu"
                    aria-controls="client-actions-${clientId}-menu"
                    aria-expanded="false"
                    aria-label="${localizer.text("common.actions")}">
                @template.tag.icon(name = "more-horizontal")
            </button>
            <div id="client-actions-${clientId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[11rem]">
                <div role="menu" id="client-actions-${clientId}-menu" aria-labelledby="client-actions-${clientId}-trigger">
                    <a href="${baseUrl}" role="menuitem">
                        <span>${localizer.localize("common.edit")}</span>
                    </a>
                    <hr role="separator" />
                    <form method="post"
                          action="${baseUrl}/status"
                          hx-post="${baseUrl}/status"
                          hx-target="#client-row-${clientId}"
                          hx-swap="outerHTML"
                          hx-disinherit="hx-target hx-swap"
                          class="w-full">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <input type="hidden" name="enabled" value="${client.enabled() ? "false" : "true"}">
                        <input type="hidden" name="view" value="row">
                        <button type="submit" role="menuitem" class="w-full text-left">
                            @if(client.enabled())
                                <span>${localizer.localize("common.disable")}</span>
                            @else
                                <span>${localizer.localize("common.enable")}</span>
                            @endif
                        </button>
                    </form>
                    <form method="post"
                          action="${baseUrl}/delete"
                          hx-delete="${baseUrl}"
                          hx-confirm="${localizer.text("admin.clients.danger.confirm", client.clientId())}"
                          class="w-full">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                            <span>${localizer.localize("common.delete")}</span>
                        </button>
                    </form>
                </div>
            </div>
        </div>
    </td>
</tr>
