@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm

!{String realmId = realm.id().toString();}
!{String baseUrl = "/admin/realms/" + realm.name();}

<tr id="realm-row-${realmId}">
    <td class="text-left">
        <div class="flex items-center gap-2">
            <a href="${baseUrl}" class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs">
                ${realm.displayName() != null ? realm.displayName() : realm.name()}
            </a>
            @if(realm.isMaster())
                <span class="badge" data-variant="secondary">
                    @template.tag.icon(name = "lock", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.realms.badge.master")}</span>
                </span>
            @endif
        </div>
    </td>
    <td class="text-left">
        <span class="font-mono text-xs text-muted-foreground">${realm.name()}</span>
    </td>
    <td class="text-left whitespace-nowrap">
        @if(realm.enabled())
            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
        @else
            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
        @endif
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">
        ${AdminLayoutModel.formatTimestamp(realm.createdAt())}
    </td>
    <td class="text-right whitespace-nowrap">
        <div id="realm-actions-${realmId}" class="dropdown-menu">
            <button type="button"
                    id="realm-actions-${realmId}-trigger"
                    class="btn"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-haspopup="menu"
                    aria-controls="realm-actions-${realmId}-menu"
                    aria-expanded="false"
                    aria-label="${localizer.text("common.actions")}">
                @template.tag.icon(name = "more-horizontal")
            </button>
            <div id="realm-actions-${realmId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[11rem]">
                <div role="menu" id="realm-actions-${realmId}-menu" aria-labelledby="realm-actions-${realmId}-trigger">
                    <a href="${baseUrl}" role="menuitem">
                        <span>${localizer.localize(layout.canEditActiveRealm() ? "common.edit" : "common.view")}</span>
                    </a>
                    @if(layout.canManageRealms())
                        @if(!realm.isMaster())
                            <hr role="separator" />
                            <form method="post"
                                  action="${baseUrl}/status"
                                  hx-post="${baseUrl}/status"
                                  hx-target="#realm-row-${realmId}"
                                  hx-swap="outerHTML"
                                  hx-disinherit="hx-target hx-swap"
                                  class="w-full">
                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                <input type="hidden" name="enabled" value="${realm.enabled() ? "false" : "true"}">
                                <input type="hidden" name="view" value="row">
                                <button type="submit" role="menuitem" class="w-full text-left">
                                    @if(realm.enabled())
                                        <span>${localizer.localize("common.disable")}</span>
                                    @else
                                        <span>${localizer.localize("common.enable")}</span>
                                    @endif
                                </button>
                            </form>
                            <form method="post"
                                  action="${baseUrl}/delete"
                                  hx-delete="${baseUrl}"
                                  hx-confirm="${localizer.text("admin.realms.danger.confirm", realm.name())}"
                                  class="w-full">
                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                                    <span>${localizer.localize("common.delete")}</span>
                                </button>
                            </form>
                        @else
                            <hr role="separator" />
                            <button type="button" role="menuitem" disabled title="${localizer.text("admin.realms.master.protected")}">
                                <span>${localizer.localize("common.disable")}</span>
                            </button>
                        @endif
                    @endif
                </div>
            </div>
        </div>
    </td>
</tr>
