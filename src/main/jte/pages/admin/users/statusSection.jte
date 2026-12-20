@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param String statusUpdateMessage = null

<section id="user-status-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.status.title")}</h2>
                @if(user.enabled())
                    <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
                @else
                    <span class="badge" data-variant="destructive">${localizer.localize("common.disabled")}</span>
                @endif
                @if(user.isLocked())
                    <span class="badge" data-variant="destructive">
                        @template.tag.icon(name = "lock", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.users.badge.locked")}</span>
                    </span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">
                @if(user.enabled())
                    ${localizer.localize("admin.users.detail.status.enabledDescription")}
                @else
                    ${localizer.localize("admin.users.detail.status.disabledDescription")}
                @endif
            </p>
            @if(user.isLocked())
                <p class="text-xs text-muted-foreground tabular-nums">
                    ${localizer.localize("admin.users.detail.status.lockedUntil", AdminLayoutModel.formatTimestamp(user.lockedUntil()), user.failedLoginAttempts())}
                </p>
            @endif
        </div>

        <div class="flex flex-wrap items-center gap-2 shrink-0">
            @if(user.isLocked())
                <form method="post"
                      action="/admin/realms/${realm.name()}/users/${user.id().toString()}/unlock"
                      hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/unlock"
                      hx-target="#user-status-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit" class="btn" data-variant="outline">
                        @template.tag.icon(name = "unlock", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.users.detail.status.unlockAction")}</span>
                    </button>
                </form>
            @endif

            <form method="post"
                  action="/admin/realms/${realm.name()}/users/${user.id().toString()}/status"
                  hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/status"
                  hx-target="#user-status-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <input type="hidden" name="enabled" value="${user.enabled() ? "false" : "true"}">
                <input type="hidden" name="view" value="detail">
                <button type="submit" class="btn" data-variant="outline">
                    @if(user.enabled())
                        ${localizer.localize("common.disable")}
                    @else
                        ${localizer.localize("common.enable")}
                    @endif
                </button>
            </form>
        </div>
    </div>

    @if(statusUpdateMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${statusUpdateMessage}</section>
        </div>
    @endif
</section>
