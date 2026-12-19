@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user

!{String fullName = ((user.firstName() != null ? user.firstName() : "") + " " + (user.lastName() != null ? user.lastName() : "")).trim();}

<tr id="user-row-${user.id().toString()}">
    <td class="text-left">
        <div class="flex flex-col gap-0.5 min-w-0">
            <div class="flex items-center gap-2">
                <a href="/admin/realms/${realm.name()}/users/${user.id().toString()}" class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs">
                    ${user.username()}
                </a>
                @if(!fullName.isEmpty())
                    <span class="text-xs text-muted-foreground">${fullName}</span>
                @endif
            </div>
            <span class="font-mono text-xs text-muted-foreground max-w-[16rem] truncate">${user.id().toString()}</span>
        </div>
    </td>
    <td class="text-left text-sm text-muted-foreground">
        ${user.email() != null ? user.email() : "—"}
    </td>
    <td class="text-left whitespace-nowrap">
        @if(user.enabled())
            <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
        @else
            <span class="badge" data-variant="destructive">${localizer.localize("common.disabled")}</span>
        @endif
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap">
        ${AdminLayoutModel.formatTimestamp(user.createdAt())}
    </td>
    <td class="text-right whitespace-nowrap">
        <div class="inline-flex items-center justify-end gap-2">
            <form method="post"
                  action="/admin/realms/${realm.name()}/users/${user.id().toString()}/status"
                  hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/status"
                  hx-target="#user-row-${user.id().toString()}"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  class="inline">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <input type="hidden" name="enabled" value="${!user.enabled()}">
                <input type="hidden" name="view" value="row">
                <button type="submit" class="btn" data-variant="ghost">
                    @if(user.enabled())
                        ${localizer.localize("common.disable")}
                    @else
                        ${localizer.localize("common.enable")}
                    @endif
                </button>
            </form>
            <a href="/admin/realms/${realm.name()}/users/${user.id().toString()}" class="btn" data-variant="outline">
                ${localizer.localize("common.edit")}
            </a>
        </div>
    </td>
</tr>
