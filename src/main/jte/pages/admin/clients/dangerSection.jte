@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param String deleteErrorMessage = null

<section id="client-danger-section" class="rounded-xl border border-destructive/40 bg-card p-6 space-y-4">
    <div class="flex items-start justify-between gap-4">
        <div class="space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.detail.danger.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.detail.danger.description")}</p>
        </div>

        <form method="post"
              action="/admin/realms/${realm.name()}/clients/${client.id().toString()}/delete"
              hx-delete="/admin/realms/${realm.name()}/clients/${client.id().toString()}"
              hx-target="#client-danger-section"
              hx-swap="outerHTML"
              hx-confirm="${localizer.text("admin.clients.detail.danger.confirm", client.clientId())}">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <button type="submit" class="btn" data-variant="destructive">
                @template.tag.icon(name = "trash")
                <span>${localizer.localize("common.delete")}</span>
            </button>
        </form>
    </div>

    @if(deleteErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            <section>${deleteErrorMessage}</section>
        </div>
    @endif
</section>
