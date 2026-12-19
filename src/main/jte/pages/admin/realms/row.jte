@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm

<tr id="realm-row-${realm.id().toString()}">
    <td class="text-left">
        <div class="flex items-center gap-2">
            <a href="/admin/realms/${realm.name()}" class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs">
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
            <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
        @else
            <span class="badge" data-variant="destructive">${localizer.localize("common.disabled")}</span>
        @endif
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap">
        ${AdminLayoutModel.formatTimestamp(realm.createdAt())}
    </td>
    <td class="text-right whitespace-nowrap">
        <div class="inline-flex items-center justify-end gap-2">
            @if(realm.isMaster())
                <button type="button"
                        class="btn"
                        data-variant="ghost"
                        disabled
                        title="${localizer.text("admin.realms.master.protected")}">
                    ${localizer.localize("common.disable")}
                </button>
            @else
                <form method="post"
                      action="/admin/realms/${realm.name()}/status"
                      hx-post="/admin/realms/${realm.name()}/status"
                      hx-target="#realm-row-${realm.id().toString()}"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      class="inline">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <input type="hidden" name="enabled" value="${!realm.enabled()}">
                    <input type="hidden" name="view" value="row">
                    <button type="submit" class="btn" data-variant="ghost">
                        @if(realm.enabled())
                            ${localizer.localize("common.disable")}
                        @else
                            ${localizer.localize("common.enable")}
                        @endif
                    </button>
                </form>
            @endif
            <a href="/admin/realms/${realm.name()}" class="btn" data-variant="outline">
                ${localizer.localize("common.edit")}
            </a>
        </div>
    </td>
</tr>
