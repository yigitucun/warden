@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param boolean smtpEnabled = false

!{String fullName = ((user.firstName() != null ? user.firstName() : "") + " " + (user.lastName() != null ? user.lastName() : "")).trim();}
!{String userId = user.id().toString();}
!{String baseUrl = "/admin/realms/" + realm.name() + "/users/" + userId;}

<tr id="user-row-${userId}">
    <td class="text-left">
        <div class="flex flex-col gap-0.5 min-w-0">
            <div class="flex items-center gap-2 min-w-0">
                <a href="${baseUrl}" class="font-medium text-foreground hover:underline max-w-[11rem] truncate focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs" title="${user.username()}">
                    ${user.username()}
                </a>
                @if(!fullName.isEmpty())
                    <span class="text-xs text-muted-foreground max-w-[8rem] truncate hidden xl:inline" title="${fullName}">${fullName}</span>
                @endif
            </div>
            <div class="flex items-center gap-1 min-w-0">
                <span class="font-mono text-xs text-muted-foreground max-w-[10rem] truncate" title="${userId}">${userId}</span>
                <button type="button"
                        class="btn shrink-0"
                        data-variant="ghost"
                        data-size="icon-xs"
                        data-copy-value="${userId}"
                        data-copied-label="${localizer.text("common.copied")}"
                        aria-label="${localizer.text("common.copy")} ${localizer.text("admin.users.field.id")}"
                        title="${localizer.text("common.copy")}">
                    @template.tag.icon(name = "copy", className = "size-3.5 shrink-0")
                </button>
            </div>
        </div>
    </td>
    <td class="text-left text-sm text-muted-foreground max-w-[12rem] truncate"
        title="${user.email() != null ? user.email() : ""}">
        ${user.email() != null ? user.email() : "—"}
    </td>
    <td class="text-left whitespace-nowrap">
        @if(user.enabled())
            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
        @else
            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
        @endif
    </td>
    <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">
        ${AdminLayoutModel.formatTimestamp(user.createdAt())}
    </td>
    <td class="text-right whitespace-nowrap">
        <div id="user-actions-${userId}" class="dropdown-menu">
            <button type="button"
                    id="user-actions-${userId}-trigger"
                    class="btn"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-haspopup="menu"
                    aria-controls="user-actions-${userId}-menu"
                    aria-expanded="false"
                    aria-label="${localizer.text("common.actions")}">
                @template.tag.icon(name = "more-horizontal")
            </button>
            <div id="user-actions-${userId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[12rem]">
                <div role="menu" id="user-actions-${userId}-menu" aria-labelledby="user-actions-${userId}-trigger">
                    <a href="${baseUrl}" role="menuitem">
                        <span>${localizer.localize("common.viewDetails")}</span>
                    </a>
                    <a href="${baseUrl}?tab=roles" role="menuitem">
                        <span>${localizer.localize("admin.users.action.assignRoles")}</span>
                    </a>
                    <a href="${baseUrl}?tab=security" role="menuitem">
                        <span>${localizer.localize("admin.users.action.changePassword")}</span>
                    </a>
                    @if(smtpEnabled && user.email() != null && !user.emailVerified())
                        <form method="post" action="${baseUrl}/send-verification-email" class="w-full">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <button type="submit" role="menuitem" class="w-full text-left">
                                <span>${localizer.localize("admin.users.action.sendVerificationEmail")}</span>
                            </button>
                        </form>
                    @endif
                    <hr role="separator" />
                    <form method="post"
                          action="${baseUrl}/status"
                          hx-post="${baseUrl}/status"
                          hx-target="#user-row-${userId}"
                          hx-swap="outerHTML"
                          hx-disinherit="hx-target hx-swap"
                          class="w-full">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <input type="hidden" name="enabled" value="${user.enabled() ? "false" : "true"}">
                        <input type="hidden" name="view" value="row">
                        <button type="submit" role="menuitem" class="w-full text-left">
                            @if(user.enabled())
                                <span>${localizer.localize("common.disable")}</span>
                            @else
                                <span>${localizer.localize("common.enable")}</span>
                            @endif
                        </button>
                    </form>
                    <form method="post"
                          action="${baseUrl}/delete"
                          hx-delete="${baseUrl}"
                          hx-confirm="${localizer.text("admin.users.danger.confirm", user.username())}"
                          data-confirm-title="${localizer.text("admin.users.detail.danger.deleteTitle")}"
                          data-confirm-label="${localizer.text("common.delete")}"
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
