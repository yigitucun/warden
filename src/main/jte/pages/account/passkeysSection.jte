@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.passkey.domain.UserPasskey
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param boolean passkeysEnabled = true
@param List<UserPasskey> passkeys = List.of()

<section id="account-passkeys-section"
         data-passkey-account
         data-options-url="/realms/${realmName}/account/passkeys/options"
         data-register-url="/realms/${realmName}/account/passkeys"
         data-msg-unsupported="${localizer.text("passkey.error.unsupported")}"
         data-msg-cancelled="${localizer.text("passkey.error.cancelled")}"
         data-msg-already-registered="${localizer.text("account.passkeys.error.alreadyRegistered")}"
         data-msg-register-failed="${localizer.text("account.passkeys.error.registerFailed")}"
         data-msg-rename-failed="${localizer.text("account.passkeys.error.renameFailed")}"
         data-msg-delete-failed="${localizer.text("account.passkeys.error.deleteFailed")}"
         data-msg-last-mfa="${localizer.text("account.passkeys.error.lastMfa")}"
         data-msg-renamed="${localizer.text("account.passkeys.status.renamed")}"
         data-msg-deleted="${localizer.text("account.passkeys.status.deleted")}"
         data-msg-untitled="${localizer.text("account.passkeys.untitled")}"
         class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.passkeys.title")}</h2>
                @if(!passkeys.isEmpty())
                    <span class="badge tabular-nums" data-variant="secondary">${passkeys.size()}</span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">${localizer.localize("account.passkeys.description")}</p>
        </div>
    </div>

    <div data-passkey-feedback class="hidden"></div>

    @if(passkeysEnabled)
        <form data-passkey-register-form class="flex flex-col gap-2 sm:flex-row sm:items-center">
            <label for="passkey-label-input" class="sr-only">${localizer.localize("account.passkeys.field.label")}</label>
            <input id="passkey-label-input"
                   type="text"
                   maxlength="128"
                   data-passkey-label-input
                   class="input flex-1"
                   placeholder="${localizer.text("account.passkeys.field.labelPlaceholder")}">
            <button type="submit" data-passkey-register-btn class="btn shrink-0" data-variant="outline">
                @template.tag.icon(name = "plus", dataIcon = "inline-start")
                <span>${localizer.localize("account.passkeys.action.add")}</span>
            </button>
        </form>
    @else
        <p class="text-sm text-muted-foreground">${localizer.localize("account.passkeys.disabled")}</p>
    @endif

    <div data-passkey-empty class="rounded-lg border border-dashed p-6 text-center space-y-1 ${passkeys.isEmpty() ? "" : "hidden"}">
        <p class="text-sm font-medium text-foreground">${localizer.localize("account.passkeys.empty.title")}</p>
        <p class="text-xs text-muted-foreground">${localizer.localize("account.passkeys.empty.description")}</p>
    </div>

    @if(!passkeys.isEmpty())
        <ul class="divide-y border rounded-lg" data-passkey-list>
            @for(UserPasskey pk : passkeys)
                !{
                    String displayLabel = (pk.label() != null && !pk.label().isBlank())
                            ? pk.label()
                            : localizer.text("account.passkeys.untitled");
                }
                <li data-passkey-item class="p-4 space-y-3">
                    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <div class="space-y-1 min-w-0">
                            <div class="flex flex-wrap items-center gap-2">
                                @template.tag.icon(name = "keys", className = "size-4 shrink-0 text-muted-foreground")
                                <span data-passkey-label-text class="text-sm font-medium text-foreground truncate">${displayLabel}</span>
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

                        <div class="flex items-center gap-2 shrink-0">
                            <button type="button"
                                    data-passkey-rename-toggle
                                    class="btn"
                                    data-variant="outline"
                                    data-size="sm">
                                ${localizer.localize("account.passkeys.action.rename")}
                            </button>
                            <button type="button"
                                    data-passkey-delete-btn
                                    data-delete-url="/realms/${realmName}/account/passkeys/${pk.id().toString()}"
                                    data-confirm-title="${localizer.text("account.passkeys.delete.confirmTitle")}"
                                    data-confirm-message="${localizer.text("account.passkeys.delete.confirmMessage", displayLabel)}"
                                    data-confirm-action="${localizer.text("account.passkeys.action.remove")}"
                                    class="btn"
                                    data-variant="destructive"
                                    data-size="sm">
                                ${localizer.localize("account.passkeys.action.remove")}
                            </button>
                        </div>
                    </div>

                    <form data-passkey-rename-form
                          data-rename-url="/realms/${realmName}/account/passkeys/${pk.id().toString()}"
                          class="hidden flex flex-col gap-2 pt-2 border-t sm:flex-row sm:items-center">
                        <label class="sr-only">${localizer.localize("account.passkeys.field.label")}</label>
                        <input type="text"
                               name="label"
                               maxlength="128"
                               value="${pk.label() != null ? pk.label() : ""}"
                               placeholder="${localizer.text("account.passkeys.field.labelPlaceholder")}"
                               class="input flex-1">
                        <div class="flex items-center gap-2 shrink-0">
                            <button type="submit" class="btn" data-variant="primary" data-size="sm">
                                ${localizer.localize("common.save")}
                            </button>
                            <button type="button" data-passkey-rename-cancel class="btn" data-variant="ghost" data-size="sm">
                                ${localizer.localize("common.cancel")}
                            </button>
                        </div>
                    </form>
                </li>
            @endfor
        </ul>
    @endif
</section>
