@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param IdentityProvider provider

<tr id="idp-row-${provider.id().toString()}">
    <td class="text-left align-middle">
        <div class="flex items-center gap-2.5 min-w-0">
            @template.tag.icon(name = provider.providerType().iconName(), className = "size-4 shrink-0 text-foreground")
            <div class="flex flex-col gap-0.5 min-w-0">
                <a href="/admin/realms/${realm.name()}/identity-providers/${provider.id().toString()}"
                   class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs">
                    ${provider.displayName()}
                </a>
                <span class="font-mono text-xs text-muted-foreground">${provider.alias()}</span>
            </div>
        </div>
    </td>
    <td class="text-left align-middle whitespace-nowrap">
        <span class="badge font-mono" data-variant="secondary">${provider.providerType().name()}</span>
    </td>
    <td class="text-left align-middle">
        <span class="font-mono text-xs text-foreground block max-w-[16rem] truncate">${provider.clientId()}</span>
    </td>
    <td class="text-left align-middle whitespace-nowrap">
        @if(provider.autoCreateUsers())
            <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
        @else
            <span class="badge" data-variant="secondary">${localizer.localize("common.disabled")}</span>
        @endif
    </td>
    <td class="text-left align-middle whitespace-nowrap">
        @if(provider.enabled())
            <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
        @else
            <span class="badge" data-variant="destructive">${localizer.localize("common.disabled")}</span>
        @endif
    </td>
    <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap">
        ${AdminLayoutModel.formatTimestamp(provider.createdAt())}
    </td>
    <td class="text-right align-middle whitespace-nowrap">
        <div class="inline-flex items-center justify-end gap-2">
            <form method="post"
                  action="/admin/realms/${realm.name()}/identity-providers/${provider.id().toString()}/status"
                  hx-post="/admin/realms/${realm.name()}/identity-providers/${provider.id().toString()}/status"
                  hx-target="#idp-row-${provider.id().toString()}"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  class="inline">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <input type="hidden" name="enabled" value="${!provider.enabled()}">
                <input type="hidden" name="view" value="row">
                <button type="submit" class="btn" data-variant="ghost">
                    @if(provider.enabled())
                        ${localizer.localize("common.disable")}
                    @else
                        ${localizer.localize("common.enable")}
                    @endif
                </button>
            </form>
            <a href="/admin/realms/${realm.name()}/identity-providers/${provider.id().toString()}" class="btn" data-variant="outline">
                ${localizer.localize("common.edit")}
            </a>
        </div>
    </td>
</tr>
