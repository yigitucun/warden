@import com.yigitucun.warden.admin.web.AdminKeyView
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param AdminKeyView key

<tr id="key-row-${key.id().toString()}">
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
        <span class="font-mono text-xs text-muted-foreground">${key.algorithm()}</span>
    </td>
    <td class="text-left whitespace-nowrap">
        @if(key.active())
            <span class="badge" data-variant="outline">${localizer.localize("admin.keys.status.active")}</span>
        @elseif(key.revoked())
            <span class="badge" data-variant="destructive">${localizer.localize("admin.keys.status.revoked")}</span>
        @else
            <span class="badge" data-variant="secondary">${localizer.localize("admin.keys.status.passive")}</span>
        @endif
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap">
        ${AdminLayoutModel.formatTimestamp(key.createdAt())}
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap">
        ${AdminLayoutModel.formatTimestamp(key.endedAt())}
    </td>
    <td class="text-right whitespace-nowrap">
        <div class="inline-flex items-center justify-end gap-2">
            @if(!key.revoked())
                <form method="post"
                      action="/admin/realms/${realm.name()}/keys/${key.id().toString()}/revoke"
                      hx-post="/admin/realms/${realm.name()}/keys/${key.id().toString()}/revoke"
                      hx-target="#keys-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      hx-disabled-elt="find button[type='submit']"
                      hx-confirm="${localizer.text("admin.keys.action.revokeConfirm", key.kid())}"
                      class="inline">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit" class="btn" data-variant="ghost">
                        @template.tag.icon(name = "ban", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.keys.action.revoke")}</span>
                    </button>
                </form>
            @else
                <span class="inline-flex h-8 items-center text-xs text-muted-foreground">—</span>
            @endif
        </div>
    </td>
</tr>
