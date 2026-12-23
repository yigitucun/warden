@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.passkey.domain.UserPasskey
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param Realm realm
@param User user
@param List<UserPasskey> passkeys = List.of()

<section id="user-passkeys-section"
         data-admin-passkeys
         data-msg-deleted="${localizer.text("admin.users.detail.passkeys.status.removed")}"
         data-msg-delete-failed="${localizer.text("admin.users.detail.passkeys.error.removeFailed")}"
         class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="space-y-1 min-w-0">
        <div class="flex flex-wrap items-center gap-2">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.passkeys.title")}</h2>
            <span class="badge tabular-nums" data-variant="secondary">${passkeys.size()}</span>
        </div>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.passkeys.description")}</p>
    </div>

    <div data-passkey-feedback class="hidden"></div>

    <div data-passkey-empty class="rounded-lg border border-dashed p-5 text-center space-y-1 ${passkeys.isEmpty() ? "" : "hidden"}">
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.passkeys.empty")}</p>
    </div>

    @if(!passkeys.isEmpty())
        <ul class="divide-y border rounded-lg">
            @for(UserPasskey pk : passkeys)
                !{
                    String displayLabel = (pk.label() != null && !pk.label().isBlank())
                            ? pk.label()
                            : localizer.text("account.passkeys.untitled");
                }
                <li data-passkey-item class="p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div class="space-y-1 min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                            @template.tag.icon(name = "keys", className = "size-4 shrink-0 text-muted-foreground")
                            <span class="text-sm font-medium text-foreground truncate">${displayLabel}</span>
                            @if(pk.backupState())
                                <span class="badge" data-variant="secondary">${localizer.localize("account.passkeys.badge.synced")}</span>
                            @elseif(pk.backupEligible())
                                <span class="badge" data-variant="outline">${localizer.localize("account.passkeys.badge.backupEligible")}</span>
                            @else
                                <span class="badge" data-variant="outline">${localizer.localize("account.passkeys.badge.deviceBound")}</span>
                            @endif
                        </div>
                        <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground tabular-nums">
                            <span>${localizer.localize("account.passkeys.meta.created", AdminLayoutModel.formatTimestamp(pk.createdAt()))}</span>
                            @if(pk.lastUsedAt() != null)
                                <span>${localizer.localize("account.passkeys.meta.lastUsed", AdminLayoutModel.formatTimestamp(pk.lastUsedAt()))}</span>
                            @else
                                <span>${localizer.localize("account.passkeys.meta.neverUsed")}</span>
                            @endif
                        </div>
                    </div>

                    <button type="button"
                            data-admin-passkey-delete
                            data-delete-url="/admin/realms/${realm.name()}/users/${user.id().toString()}/passkeys/${pk.id().toString()}"
                            data-confirm-title="${localizer.text("admin.users.detail.passkeys.removeConfirmTitle")}"
                            data-confirm-message="${localizer.text("admin.users.detail.passkeys.removeConfirmMessage", displayLabel, user.username())}"
                            data-confirm-action="${localizer.text("admin.users.detail.passkeys.removeAction")}"
                            class="btn shrink-0"
                            data-variant="destructive"
                            data-size="sm">
                        ${localizer.localize("admin.users.detail.passkeys.removeAction")}
                    </button>
                </li>
            @endfor
        </ul>
    @endif
</section>
