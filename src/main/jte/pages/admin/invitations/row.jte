@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.invitation.domain.InvitationStatus
@import com.yigitucun.warden.invitation.domain.UserInvitationView
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param UserInvitationView invitation

!{String invitationId = invitation.id().toString();}
!{String baseUrl = "/admin/realms/" + realm.name() + "/invitations/" + invitationId;}
!{
    String statusVariant = switch (invitation.status()) {
        case PENDING -> "info";
        case ACCEPTED -> "success";
        case EXPIRED -> "warning";
        case REVOKED -> "danger";
    };
    String statusKey = "admin.invitations.status." + invitation.status().name();
}

<tr id="invitation-row-${invitationId}">
    <td class="text-left">
        <div class="flex flex-col gap-0.5 min-w-0">
            <span class="font-medium text-foreground max-w-[13rem] truncate" title="${invitation.email()}">
                ${invitation.email()}
            </span>
            @if(invitation.clientId() != null && !invitation.clientId().isBlank())
                <span class="text-xs text-muted-foreground font-mono truncate">${invitation.clientId()}</span>
            @endif
        </div>
    </td>
    <td class="text-left whitespace-nowrap">
        @template.tag.statusBadge(variant = statusVariant, label = @`${localizer.localize(statusKey)}`)
    </td>
    <td class="text-left">
        @if(invitation.roleNames().isEmpty())
            <span class="text-sm text-muted-foreground">—</span>
        @else
            <div class="flex flex-wrap gap-1">
                @for(String roleName : invitation.roleNames())
                    <span class="badge" data-variant="secondary">${roleName}</span>
                @endfor
            </div>
        @endif
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">
        ${AdminLayoutModel.formatTimestamp(invitation.createdAt())}
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden md:table-cell">
        ${AdminLayoutModel.formatTimestamp(invitation.expiresAt())}
    </td>
    <td class="text-left text-sm text-muted-foreground max-w-[10rem] truncate hidden 2xl:table-cell"
        title="${invitation.inviterName() != null ? invitation.inviterName() : ""}">
        ${invitation.inviterName() != null && !invitation.inviterName().isBlank() ? invitation.inviterName() : "—"}
    </td>
    <td class="text-right whitespace-nowrap">
        @if(invitation.canResendOrRevoke())
            <div class="inline-flex items-center justify-end gap-1.5">
                <form method="post"
                      action="${baseUrl}/resend"
                      hx-post="${baseUrl}/resend"
                      hx-target="#invitation-row-${invitationId}"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      hx-confirm="${localizer.text("admin.invitations.confirm.resend", invitation.email())}">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit"
                            class="btn"
                            data-variant="outline"
                            data-size="xs"
                            aria-label="${localizer.text("admin.invitations.action.resendAria", invitation.email())}">
                        @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                        <span>${localizer.localize("admin.invitations.action.resend")}</span>
                    </button>
                </form>
                <form method="post"
                      action="${baseUrl}/revoke"
                      hx-post="${baseUrl}/revoke"
                      hx-target="#invitation-row-${invitationId}"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      hx-confirm="${localizer.text("admin.invitations.confirm.revoke", invitation.email())}">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit"
                            class="btn"
                            data-variant="ghost"
                            data-size="xs"
                            aria-label="${localizer.text("admin.invitations.action.revokeAria", invitation.email())}">
                        @template.tag.icon(name = "ban", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                        <span>${localizer.localize("admin.invitations.action.revoke")}</span>
                    </button>
                </form>
            </div>
        @else
            <span class="text-xs text-muted-foreground">—</span>
        @endif
    </td>
</tr>
