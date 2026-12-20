@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String statusErrorMessage = null
@param String statusUpdateMessage = null

<section id="realm-status-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.realms.detail.status.title")}</h2>
                @if(realm.enabled())
                    <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
                @else
                    <span class="badge" data-variant="destructive">${localizer.localize("common.disabled")}</span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">
                @if(realm.isMaster())
                    ${localizer.localize("admin.realms.master.protected")}
                @elseif(realm.enabled())
                    ${localizer.localize("admin.realms.detail.status.enabledDescription")}
                @else
                    ${localizer.localize("admin.realms.detail.status.disabledDescription")}
                @endif
            </p>
        </div>

        @if(realm.isMaster())
            <button type="button"
                    class="btn shrink-0 self-start"
                    data-variant="outline"
                    disabled
                    title="${localizer.text("admin.realms.master.protected")}">
                @template.tag.icon(name = "lock", dataIcon = "inline-start")
                <span>${localizer.localize("common.disable")}</span>
            </button>
        @else
            <form method="post"
                  action="/admin/realms/${realm.name()}/status"
                  hx-post="/admin/realms/${realm.name()}/status"
                  hx-target="#realm-status-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  class="shrink-0">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <input type="hidden" name="enabled" value="${realm.enabled() ? "false" : "true"}">
                <input type="hidden" name="view" value="detail">
                <button type="submit" class="btn" data-variant="outline">
                    @if(realm.enabled())
                        ${localizer.localize("common.disable")}
                    @else
                        ${localizer.localize("common.enable")}
                    @endif
                </button>
            </form>
        @endif
    </div>

    @if(statusErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${statusErrorMessage}</section>
        </div>
    @endif

    @if(statusUpdateMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${statusUpdateMessage}</section>
        </div>
    @endif
</section>
