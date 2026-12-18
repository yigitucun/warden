@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String deleteErrorMessage = null

<section id="realm-danger-section" class="rounded-xl border border-destructive/40 bg-card p-6 space-y-4">
    <div class="flex items-start justify-between gap-4">
        <div class="space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.realms.detail.danger.title")}</h2>
            <p class="text-sm text-muted-foreground">
                @if(realm.isMaster())
                    ${localizer.localize("admin.realms.master.protected")}
                @else
                    ${localizer.localize("admin.realms.detail.danger.description")}
                @endif
            </p>
        </div>

        @if(realm.isMaster())
            <button type="button"
                    class="btn"
                    data-variant="destructive"
                    disabled
                    title="${localizer.text("admin.realms.master.protected")}"
                    aria-label="${localizer.text("admin.realms.master.protected")}">
                @template.tag.icon(name = "lock")
                <span>${localizer.localize("common.delete")}</span>
            </button>
        @else
            <form method="post"
                  action="/admin/realms/${realm.name()}/delete"
                  hx-delete="/admin/realms/${realm.name()}"
                  hx-target="#realm-danger-section"
                  hx-swap="outerHTML"
                  hx-confirm="${localizer.text("admin.realms.detail.danger.confirm", realm.name())}">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <button type="submit" class="btn" data-variant="destructive">
                    @template.tag.icon(name = "trash")
                    <span>${localizer.localize("common.delete")}</span>
                </button>
            </form>
        @endif
    </div>

    @if(deleteErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            <section>${deleteErrorMessage}</section>
        </div>
    @endif
</section>
