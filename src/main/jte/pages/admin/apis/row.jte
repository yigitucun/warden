@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.resourceserver.domain.ResourceServer
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param ResourceServer resourceServer
@param long scopeCount

!{String rsId = resourceServer.id().toString();}
!{String baseUrl = "/admin/realms/" + realm.name() + "/apis/" + rsId;}

<tr id="api-row-${rsId}">
    <td class="text-left align-middle">
        <div class="flex flex-col gap-0.5 min-w-0">
            <a href="${baseUrl}" class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs">
                ${resourceServer.name()}
            </a>
            @if(resourceServer.description() != null && !resourceServer.description().isBlank())
                <span class="text-xs text-muted-foreground max-w-[20rem] truncate">${resourceServer.description()}</span>
            @endif
        </div>
    </td>
    <td class="text-left align-middle whitespace-nowrap">
        <div class="inline-flex items-center gap-1.5 min-w-0">
            <code class="font-mono text-xs text-muted-foreground max-w-[20rem] truncate">${resourceServer.identifier()}</code>
            <button type="button"
                    class="btn shrink-0"
                    data-variant="ghost"
                    data-size="icon-sm"
                    data-copy-value="${resourceServer.identifier()}"
                    data-copied-label="${localizer.text("common.copied")}"
                    aria-label="${localizer.text("common.copy")} ${resourceServer.identifier()}"
                    title="${localizer.text("common.copy")}">
                @template.tag.icon(name = "copy", className = "size-3.5 shrink-0")
            </button>
        </div>
    </td>
    <td class="text-right align-middle whitespace-nowrap">
        <span class="badge tabular-nums" data-variant="secondary">${scopeCount}</span>
    </td>
    <td class="text-left align-middle whitespace-nowrap">
        @if(resourceServer.enabled())
            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
        @else
            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
        @endif
    </td>
    <td class="text-right align-middle whitespace-nowrap">
        <div id="api-actions-${rsId}" class="dropdown-menu">
            <button type="button"
                    id="api-actions-${rsId}-trigger"
                    class="btn"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-haspopup="menu"
                    aria-controls="api-actions-${rsId}-menu"
                    aria-expanded="false"
                    aria-label="${localizer.text("common.actions")}">
                @template.tag.icon(name = "more-horizontal")
            </button>
            <div id="api-actions-${rsId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[11rem]">
                <div role="menu" id="api-actions-${rsId}-menu" aria-labelledby="api-actions-${rsId}-trigger">
                    <a href="${baseUrl}" role="menuitem">
                        <span>${localizer.localize("common.edit")}</span>
                    </a>
                    <hr role="separator" />
                    <form method="post"
                          action="${baseUrl}/status"
                          hx-post="${baseUrl}/status"
                          hx-target="#api-row-${rsId}"
                          hx-swap="outerHTML"
                          hx-disinherit="hx-target hx-swap"
                          class="w-full">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <input type="hidden" name="enabled" value="${resourceServer.enabled() ? "false" : "true"}">
                        <button type="submit" role="menuitem" class="w-full text-left">
                            @if(resourceServer.enabled())
                                <span>${localizer.localize("common.disable")}</span>
                            @else
                                <span>${localizer.localize("common.enable")}</span>
                            @endif
                        </button>
                    </form>
                    <form method="post"
                          action="${baseUrl}/delete"
                          hx-delete="${baseUrl}"
                          hx-confirm="${localizer.text("admin.apis.danger.confirm", resourceServer.identifier())}"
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
