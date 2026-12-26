@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param String statusUpdateMessage = null
@param boolean oobHeaderStatus = false

<section id="client-status-section" class="rounded-xl border border-destructive/35 bg-destructive/[0.03] dark:bg-destructive/[0.06] p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div class="space-y-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2">
                <h3 class="text-sm font-semibold text-foreground">
                    @if(client.enabled())
                        ${localizer.localize("admin.clients.detail.danger.disableTitle")}
                    @else
                        ${localizer.localize("admin.clients.detail.danger.enableTitle")}
                    @endif
                </h3>
                @if(client.enabled())
                    @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                @else
                    @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                @endif
            </div>
            <p class="text-sm text-muted-foreground break-words">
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
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              class="shrink-0">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <input type="hidden" name="enabled" value="${client.enabled() ? "false" : "true"}">
            <input type="hidden" name="view" value="detail">
            @if(client.enabled())
                <button type="submit" class="btn border-destructive/40 text-destructive hover:bg-destructive/10" data-variant="outline">
                    ${localizer.localize("admin.clients.detail.danger.disableAction")}
                </button>
            @else
                <button type="submit" class="btn" data-variant="outline">
                    ${localizer.localize("admin.clients.detail.danger.enableAction")}
                </button>
            @endif
        </form>
    </div>

</section>
@if(oobHeaderStatus)
    <span id="client-header-status-badge" class="inline-flex shrink-0" hx-swap-oob="outerHTML">
        @if(client.enabled())
            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
        @else
            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
        @endif
    </span>
@endif
