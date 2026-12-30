@import java.util.List
@import com.yigitucun.warden.admin.web.AdminConnectedAccountView
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param List<AdminConnectedAccountView> connectedAccounts = List.of()
@param String connectedAccountsStatusMessage = null

<div id="user-connected-accounts-section" class="w-full space-y-4">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.connectedAccounts.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.connectedAccounts.description")}</p>
    </div>

    @if(connectedAccountsStatusMessage != null && !connectedAccountsStatusMessage.isBlank())
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${connectedAccountsStatusMessage}</section>
        </div>
    @endif

    @if(connectedAccounts.isEmpty())
        @template.components.empty_state(
            iconName = "link-2",
            title = localizer.text("admin.users.connectedAccounts.empty.title"),
            description = localizer.text("admin.users.connectedAccounts.empty.description")
        )
    @else
        <div class="rounded-xl border bg-card overflow-hidden">
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.users.connectedAccounts.table.provider")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.users.connectedAccounts.table.externalId")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.users.connectedAccounts.table.email")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.users.connectedAccounts.table.linkedAt")}</th>
                            @if(layout.canEditActiveRealm())
                                <th scope="col" class="text-right">${localizer.localize("admin.users.connectedAccounts.table.actions")}</th>
                            @endif
                        </tr>
                    </thead>
                    <tbody>
                        @for(AdminConnectedAccountView account : connectedAccounts)
                            <tr>
                                <td class="text-left align-middle">
                                    <div class="flex items-center gap-2.5 min-w-0">
                                        @template.tag.icon(name = account.providerIconName(), className = "size-4 shrink-0 text-foreground")
                                        <div class="flex flex-col gap-0.5 min-w-0">
                                            <span class="font-medium text-foreground">${account.providerDisplayName()}</span>
                                            <span class="font-mono text-xs text-muted-foreground">${account.providerAlias()}</span>
                                        </div>
                                    </div>
                                </td>
                                <td class="text-left align-middle font-mono text-xs text-foreground max-w-[14rem] truncate" title="${account.externalUserId()}">${account.externalUserId()}</td>
                                <td class="text-left align-middle text-sm text-muted-foreground max-w-[16rem] truncate" title="${account.externalEmail() != null ? account.externalEmail() : ""}">${account.externalEmail() != null ? account.externalEmail() : (account.externalUsername() != null ? account.externalUsername() : "—")}</td>
                                <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap">
                                    ${AdminLayoutModel.formatTimestamp(account.createdAt())}
                                </td>
                                @if(layout.canEditActiveRealm())
                                    <td class="text-right align-middle whitespace-nowrap">
                                        @if(account.id() != null)
                                            !{
                                                String confirmText = account.lastAuthMethod()
                                                    ? localizer.text("admin.users.connectedAccounts.confirm.unlinkLastAuth", account.providerDisplayName(), user.username())
                                                    : localizer.text("admin.users.connectedAccounts.confirm.unlink", account.providerDisplayName(), user.username());
                                            }
                                            <form method="post"
                                                  action="/admin/realms/${realm.name()}/users/${user.id().toString()}/identities/${account.id().toString()}/unlink"
                                                  hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/identities/${account.id().toString()}/unlink"
                                                  hx-target="#user-connected-accounts-section"
                                                  hx-swap="outerHTML"
                                                  hx-disinherit="hx-target hx-swap"
                                                  hx-confirm="${confirmText}"
                                                  class="inline">
                                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                <button type="submit" class="btn" data-variant="outline" data-size="xs">
                                                    ${localizer.localize("admin.users.connectedAccounts.action.unlink")}
                                                </button>
                                            </form>
                                        @endif
                                    </td>
                                @endif
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>
        </div>
    @endif
</div>
