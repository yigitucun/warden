@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.invitation.domain.InvitationStatus
@import com.yigitucun.warden.invitation.domain.UserInvitationView
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param UserInvitationView invitation

!{
    String invitationId = invitation.id().toString();
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId() + "/invitations/" + invitationId;
    String statusVariant = switch (invitation.status()) {
        case PENDING -> "info";
        case ACCEPTED -> "success";
        case EXPIRED -> "warning";
        case REVOKED -> "danger";
    };
    String statusKey = "admin.invitations.status." + invitation.status().name();
}

<tr id="org-invitation-row-${invitationId}">
    <td class="text-left align-middle">
        <div class="flex flex-col gap-0.5 min-w-0">
            <span class="font-medium text-foreground max-w-[16rem] truncate" title="${invitation.email()}">
                ${invitation.email()}
            </span>
            @if(invitation.clientId() != null && !invitation.clientId().isBlank())
                <span class="text-xs text-muted-foreground font-mono truncate">${invitation.clientId()}</span>
            @endif
        </div>
    </td>
    <td class="text-left align-middle whitespace-nowrap">
        @template.tag.statusBadge(variant = statusVariant, label = @`${localizer.localize(statusKey)}`)
    </td>
    <td class="text-left align-middle">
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
    <td class="text-left align-middle hidden lg:table-cell whitespace-nowrap">
        @if(invitation.connectionKey() != null && !invitation.connectionKey().isBlank())
            <code class="badge font-mono text-xs" data-variant="outline">${invitation.connectionKey()}</code>
        @else
            <span class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.invitations.connection.any")}</span>
        @endif
    </td>
    <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden md:table-cell">
        ${AdminLayoutModel.formatTimestamp(invitation.expiresAt())}
    </td>
    <td class="text-right align-middle whitespace-nowrap">
        @if(invitation.canResendOrRevoke())
            <div class="inline-flex items-center justify-end gap-1.5">
                <form method="post"
                      action="${baseUrl}/resend"
                      hx-post="${baseUrl}/resend"
                      hx-target="#org-invitation-row-${invitationId}"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      data-confirm-title="${localizer.text("admin.invitations.action.resend")}"
                      data-confirm-message="${localizer.text("admin.invitations.confirm.resend", invitation.email())}"
                      data-confirm-label="${localizer.text("admin.invitations.action.resend")}">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit"
                            class="btn"
                            data-variant="outline"
                            data-size="sm"
                            aria-label="${localizer.text("admin.invitations.action.resendAria", invitation.email())}">
                        @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                        <span>${localizer.localize("admin.invitations.action.resend")}</span>
                    </button>
                </form>
                <form method="post"
                      action="${baseUrl}/revoke"
                      hx-post="${baseUrl}/revoke"
                      hx-target="#org-invitation-row-${invitationId}"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      data-confirm-title="${localizer.text("admin.invitations.action.revoke")}"
                      data-confirm-message="${localizer.text("admin.invitations.confirm.revoke", invitation.email())}"
                      data-confirm-label="${localizer.text("admin.invitations.action.revoke")}">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit"
                            class="btn"
                            data-variant="ghost"
                            data-size="sm"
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
