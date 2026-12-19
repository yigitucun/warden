@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param boolean mfaEnabled = false
@param String mfaStatusMessage = null

<section id="user-mfa-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.mfa.title")}</h2>
                @if(mfaEnabled)
                    <span class="badge" data-variant="outline">${localizer.localize("admin.users.detail.mfa.badge.enabled")}</span>
                @else
                    <span class="badge" data-variant="secondary">${localizer.localize("admin.users.detail.mfa.badge.disabled")}</span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">
                @if(mfaEnabled)
                    ${localizer.localize("admin.users.detail.mfa.enabledDescription")}
                @else
                    ${localizer.localize("admin.users.detail.mfa.disabledDescription")}
                @endif
            </p>
        </div>

        @if(mfaEnabled)
            <form method="post"
                  action="/admin/realms/${realm.name()}/users/${user.id().toString()}/mfa/reset"
                  hx-post="/admin/realms/${realm.name()}/users/${user.id().toString()}/mfa/reset"
                  hx-target="#user-mfa-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  hx-confirm="${localizer.text("admin.users.detail.mfa.resetConfirm", user.username())}"
                  class="shrink-0">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <button type="submit" class="btn" data-variant="outline">
                    ${localizer.localize("admin.users.detail.mfa.resetAction")}
                </button>
            </form>
        @endif
    </div>

    @if(mfaStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${mfaStatusMessage}</section>
        </div>
    @endif
</section>
