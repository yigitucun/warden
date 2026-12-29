@import java.util.List
@import com.yigitucun.warden.accesscontrol.domain.WaitlistEntry
@import com.yigitucun.warden.accesscontrol.domain.WaitlistStatus
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param WaitlistEntry entry
@param List<Role> roles = List.of()
@param List<OAuth2Client> clients = List.of()

!{
    String badgeVariant = switch (entry.status()) {
        case PENDING -> "warning";
        case APPROVED, INVITED -> "success";
        case REJECTED -> "destructive";
    };
    String statusKey = "admin.waitlist.statusLabel." + entry.status().name();
    String rowId = "waitlist-row-" + entry.id();
}

<tr id="${rowId}">
    <td class="align-middle text-left">
        <div class="font-medium text-foreground truncate max-w-[260px]">${entry.email()}</div>
        @if(entry.note() != null && !entry.note().isBlank())
            <div class="text-xs text-muted-foreground truncate max-w-[260px]">${entry.note()}</div>
        @endif
    </td>
    <td class="align-middle text-left hidden md:table-cell text-sm text-muted-foreground">
        ${entry.displayName() != null && !entry.displayName().isBlank() ? entry.displayName() : "—"}
    </td>
    <td class="align-middle text-left">
        @template.tag.statusBadge(
            variant = badgeVariant,
            label = @`${localizer.localize(statusKey)}`
        )
    </td>
    <td class="align-middle text-right hidden lg:table-cell text-xs text-muted-foreground tabular-nums">
        ${AdminLayoutModel.formatTimestamp(entry.createdAt())}
    </td>
    <td class="align-middle text-right">
        <div class="inline-flex items-center justify-end gap-1.5">
            @if(entry.status().canApprove())
                <form method="post"
                      action="/admin/realms/${realm.name()}/waitlist/${entry.id().toString()}/approve"
                      hx-post="/admin/realms/${realm.name()}/waitlist/${entry.id().toString()}/approve"
                      hx-target="#${rowId}"
                      hx-swap="outerHTML"
                      class="inline">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit" class="btn" data-variant="primary" data-size="xs">
                        ${localizer.localize("admin.waitlist.action.approve")}
                    </button>
                </form>
            @endif
            @if(entry.status().canReject())
                <form method="post"
                      action="/admin/realms/${realm.name()}/waitlist/${entry.id().toString()}/reject"
                      hx-post="/admin/realms/${realm.name()}/waitlist/${entry.id().toString()}/reject"
                      hx-target="#${rowId}"
                      hx-swap="outerHTML"
                      class="inline">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit" class="btn" data-variant="outline" data-size="xs">
                        ${localizer.localize("admin.waitlist.action.reject")}
                    </button>
                </form>
            @endif
            <form method="post"
                  action="/admin/realms/${realm.name()}/waitlist/${entry.id().toString()}/delete"
                  class="inline">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <button type="button"
                        class="btn text-destructive"
                        data-variant="ghost"
                        data-size="icon-sm"
                        data-confirm-submit="true"
                        data-confirm-title="${localizer.text("admin.waitlist.confirm.deleteTitle")}"
                        data-confirm-message="${localizer.text("admin.waitlist.confirm.deleteMessage", entry.email())}"
                        data-confirm-action="${localizer.text("common.delete")}"
                        aria-label="${localizer.text("common.delete")} ${entry.email()}"
                        title="${localizer.text("common.delete")}">
                    @template.tag.icon(name = "trash")
                </button>
            </form>
        </div>
    </td>
</tr>
