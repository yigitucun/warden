@import com.yigitucun.warden.admin.web.AdminKeyView
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param AdminKeyView key

!{String keyId = key.id().toString();}

<tr id="key-row-${keyId}">
    <td class="text-left">
        <div class="flex items-center gap-1.5 min-w-0">
            <span class="font-mono text-xs text-foreground max-w-[18rem] truncate">${key.kid()}</span>
            <button type="button"
                    class="btn shrink-0"
                    data-variant="ghost"
                    data-size="icon-xs"
                    data-copy-value="${key.kid()}"
                    data-copied-label="${localizer.text("common.copied")}"
                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.keys.table.kid")}"
                    title="${localizer.text("common.copy")}">
                @template.tag.icon(name = "copy")
            </button>
        </div>
    </td>
    <td class="text-left whitespace-nowrap">
        <span class="badge font-mono" data-variant="secondary">${key.algorithm()}</span>
    </td>
    <td class="text-left whitespace-nowrap">
        @if(key.active())
            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("admin.keys.status.active")}`)
        @elseif(key.revoked())
            @template.tag.statusBadge(variant = "danger", label = @`${localizer.localize("admin.keys.status.revoked")}`)
        @else
            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.keys.status.passive")}`)
        @endif
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">
        ${AdminLayoutModel.formatTimestamp(key.createdAt())}
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">
        ${AdminLayoutModel.formatTimestamp(key.endedAt())}
    </td>
    <td class="text-right whitespace-nowrap">
        <div id="key-actions-${keyId}" class="dropdown-menu">
            <button type="button"
                    id="key-actions-${keyId}-trigger"
                    class="btn"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-haspopup="menu"
                    aria-controls="key-actions-${keyId}-menu"
                    aria-expanded="false"
                    aria-label="${localizer.text("common.actions")}">
                @template.tag.icon(name = "more-horizontal")
            </button>
            <div id="key-actions-${keyId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[10rem]">
                <div role="menu" id="key-actions-${keyId}-menu" aria-labelledby="key-actions-${keyId}-trigger">
                    <button type="button"
                            role="menuitem"
                            class="w-full text-left"
                            data-copy-value="${key.kid()}"
                            data-copied-label="${localizer.text("common.copied")}">
                        <span>${localizer.localize("common.copy")}</span>
                    </button>
                    @if(!key.revoked())
                        <hr role="separator" />
                        <form method="post"
                              action="/admin/realms/${realm.name()}/keys/${keyId}/revoke"
                              hx-post="/admin/realms/${realm.name()}/keys/${keyId}/revoke"
                              hx-target="#keys-section"
                              hx-swap="outerHTML"
                              hx-disinherit="hx-target hx-swap"
                              hx-disabled-elt="find button[type='submit']"
                              hx-confirm="${localizer.text("admin.keys.action.revokeConfirm", key.kid())}"
                              class="w-full">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                                <span>${localizer.localize("admin.keys.action.revoke")}</span>
                            </button>
                        </form>
                    @endif
                </div>
            </div>
        </div>
    </td>
</tr>
