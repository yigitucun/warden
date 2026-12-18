@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param String statusUpdateMessage = null

<section id="client-status-section" class="rounded-xl border border-border bg-card p-6 space-y-4">
    <div class="flex items-start justify-between gap-4">
        <div class="space-y-1">
            <div class="flex items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.detail.status.title")}</h2>
                @if(client.enabled())
                    <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
                @else
                    <span class="badge" data-variant="destructive">${localizer.localize("common.disabled")}</span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">
                @if(client.enabled())
                    ${localizer.localize("admin.clients.detail.status.enabledDescription")}
                @else
                    ${localizer.localize("admin.clients.detail.status.disabledDescription")}
                @endif
            </p>
        </div>

        <form method="post"
              action="/admin/realms/${realm.name()}/clients/${client.id().toString()}/status"
              hx-post="/admin/realms/${realm.name()}/clients/${client.id().toString()}/status"
              hx-target="#client-status-section"
              hx-swap="outerHTML">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <input type="hidden" name="enabled" value="${!client.enabled()}">
            <input type="hidden" name="view" value="detail">
            <button type="submit" class="btn" data-variant="outline">
                @if(client.enabled())
                    ${localizer.localize("common.disable")}
                @else
                    ${localizer.localize("common.enable")}
                @endif
            </button>
        </form>
    </div>

    @if(statusUpdateMessage != null)
        <div role="status" class="alert">
            <section>${statusUpdateMessage}</section>
        </div>
    @endif
</section>
