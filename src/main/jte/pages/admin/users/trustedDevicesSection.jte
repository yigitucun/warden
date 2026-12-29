@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.mfa.domain.UserTrustedDevice
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param List<UserTrustedDevice> trustedDevices = List.of()
@param String trustedDevicesStatusMessage = null

<section id="user-trusted-devices-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.trustedDevices.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.trustedDevices.description")}</p>
        </div>

        @if(!trustedDevices.isEmpty())
            <form method="post"
                  action="/admin/realms/${realm.name()}/users/${user.id().toString()}/trusted-devices/revoke-all"
                  hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/trusted-devices/revoke-all"
                  hx-target="#user-trusted-devices-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  hx-confirm="${localizer.text("admin.users.detail.trustedDevices.revokeAllConfirm", user.username())}"
                  class="shrink-0">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <button type="submit" class="btn" data-variant="outline">
                    @template.tag.icon(name = "trash", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.users.detail.trustedDevices.revokeAllAction")}</span>
                </button>
            </form>
        @endif
    </div>

    @if(trustedDevicesStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <section>${trustedDevicesStatusMessage}</section>
        </div>
    @endif

    @if(trustedDevices.isEmpty())
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.trustedDevices.empty")}</p>
    @else
        <div class="table-container" tabindex="0">
            <table class="table">
                <thead>
                    <tr>
                        <th scope="col" class="text-left">${localizer.localize("account.trustedDevices.table.device")}</th>
                        <th scope="col" class="text-left">${localizer.localize("admin.sessions.table.ip")}</th>
                        <th scope="col" class="text-right">${localizer.localize("account.trustedDevices.table.lastUsed")}</th>
                        <th scope="col" class="text-right">${localizer.localize("account.trustedDevices.table.expires")}</th>
                        <th scope="col" class="text-right">${localizer.localize("admin.sessions.table.actions")}</th>
                    </tr>
                </thead>
                <tbody>
                    @for(UserTrustedDevice device : trustedDevices)
                        <tr>
                            <td class="text-left align-middle">
                                <span class="text-sm font-medium text-foreground max-w-xs truncate block"
                                      title="${device.userAgent() != null ? device.userAgent() : ""}">
                                    ${device.deviceLabel() != null ? device.deviceLabel() : "Unknown device"}
                                </span>
                            </td>
                            <td class="text-left align-middle font-mono text-xs text-muted-foreground whitespace-nowrap">
                                ${device.ipAddress() != null ? device.ipAddress() : "—"}
                            </td>
                            <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap">
                                ${AdminLayoutModel.formatTimestamp(device.lastUsedAt())}
                            </td>
                            <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap">
                                ${AdminLayoutModel.formatTimestamp(device.expiresAt())}
                            </td>
                            <td class="text-right align-middle whitespace-nowrap">
                                <form method="post"
                                      action="/admin/realms/${realm.name()}/users/${user.id().toString()}/trusted-devices/${device.id().toString()}/revoke"
                                      hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/trusted-devices/${device.id().toString()}/revoke"
                                      hx-target="#user-trusted-devices-section"
                                      hx-swap="outerHTML"
                                      hx-disinherit="hx-target hx-swap"
                                      hx-confirm="${localizer.text("admin.users.detail.trustedDevices.revokeConfirm", user.username())}"
                                      class="inline">
                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                    <button type="submit" class="btn" data-variant="outline" data-size="xs">
                                        ${localizer.localize("admin.sessions.action.revoke")}
                                    </button>
                                </form>
                            </td>
                        </tr>
                    @endfor
                </tbody>
            </table>
        </div>
    @endif
</section>
