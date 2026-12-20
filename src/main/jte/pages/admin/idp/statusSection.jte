@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param IdentityProvider provider
@param String statusUpdateMessage = null

<section id="idp-status-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.idp.detail.status.title")}</h2>
                @if(provider.enabled())
                    <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
                @else
                    <span class="badge" data-variant="destructive">${localizer.localize("common.disabled")}</span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">
                @if(provider.enabled())
                    ${localizer.localize("admin.idp.detail.status.enabledDescription")}
                @else
                    ${localizer.localize("admin.idp.detail.status.disabledDescription")}
                @endif
            </p>
        </div>

        <form method="post"
              action="/admin/realms/${realm.name()}/identity-providers/${provider.id().toString()}/status"
              hx-post="/admin/realms/${realm.name()}/identity-providers/${provider.id().toString()}/status"
              hx-target="#idp-status-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="shrink-0">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <input type="hidden" name="enabled" value="${provider.enabled() ? "false" : "true"}">
            <input type="hidden" name="view" value="detail">
            <button type="submit" class="btn" data-variant="outline">
                @if(provider.enabled())
                    ${localizer.localize("common.disable")}
                @else
                    ${localizer.localize("common.enable")}
                @endif
            </button>
        </form>
    </div>

    @if(statusUpdateMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${statusUpdateMessage}</section>
        </div>
    @endif
</section>
