@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param String generatedClientSecret = null
@param String secretErrorMessage = null
@param String secretStatusMessage = null

<section id="client-secret-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1 min-w-0">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.detail.secret.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.detail.secret.description")}</p>
        </div>

        @if(!client.isPublic())
            <form method="post"
                  action="/admin/realms/${realm.name()}/clients/${client.id().toString()}/secret/rotate"
                  hx-post="/admin/realms/${realm.name()}/clients/${client.id().toString()}/secret/rotate"
                  hx-target="#client-secret-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  hx-disabled-elt="find button[type='submit']"
                  hx-confirm="${localizer.text("admin.clients.detail.secret.rotateConfirm", client.clientId())}"
                  class="shrink-0">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <button type="submit" class="btn" data-variant="outline">
                    @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.clients.detail.secret.rotateAction")}</span>
                </button>
            </form>
        @endif
    </div>

    @if(secretErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${secretErrorMessage}</section>
        </div>
    @endif

    @if(secretStatusMessage != null && generatedClientSecret == null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${secretStatusMessage}</section>
        </div>
    @endif

    @if(generatedClientSecret != null)
        <div id="one-time-client-secret" role="alert" class="rounded-lg border bg-muted/60 p-4 space-y-3">
            <div class="flex items-start gap-2.5">
                @template.tag.icon(name = "alert-triangle", className = "size-4 shrink-0 mt-0.5 text-foreground")
                <div class="space-y-1 min-w-0">
                    <p class="text-sm font-medium text-foreground">${localizer.localize("admin.clients.detail.secret.oneTimeTitle")}</p>
                    <p class="text-xs text-foreground/80">${localizer.localize("admin.clients.detail.secret.oneTimeWarning")}</p>
                </div>
            </div>
            <div class="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2 min-w-0">
                <code class="font-mono text-xs text-foreground break-all select-all">${generatedClientSecret}</code>
                <button type="button"
                        class="btn shrink-0"
                        data-variant="outline"
                        data-copy-value="${generatedClientSecret}"
                        data-copied-label="${localizer.text("common.copied")}"
                        aria-label="${localizer.text("common.copy")} ${localizer.text("admin.clients.detail.secret.title")}"
                        title="${localizer.text("common.copy")}">
                    @template.tag.icon(name = "copy", dataIcon = "inline-start")
                    <span>${localizer.localize("common.copy")}</span>
                </button>
            </div>
        </div>
    @endif
</section>
