@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String deleteErrorMessage = null

<section id="realm-danger-section" class="rounded-xl border border-destructive/50 bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div class="space-y-1 min-w-0">
            <h2 class="text-base font-semibold tracking-tight text-destructive">${localizer.localize("admin.realms.detail.danger.title")}</h2>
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
                    class="btn shrink-0 self-start"
                    data-variant="destructive"
                    disabled
                    title="${localizer.text("admin.realms.master.protected")}">
                @template.tag.icon(name = "lock", dataIcon = "inline-start")
                <span>${localizer.localize("common.delete")}</span>
            </button>
        @else
            <form method="post"
                  action="/admin/realms/${realm.name()}/delete"
                  hx-delete="/admin/realms/${realm.name()}"
                  hx-target="#realm-danger-section"
                  hx-swap="outerHTML"
                  hx-disinherit="hx-target hx-swap"
                  hx-confirm="${localizer.text("admin.realms.detail.danger.confirm", realm.name())}"
                  data-confirm-title="${localizer.text("admin.realms.detail.danger.deleteTitle")}"
                  data-confirm-label="${localizer.text("common.delete")}"
                  class="shrink-0">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <button type="submit" class="btn" data-variant="destructive">
                    @template.tag.icon(name = "trash", dataIcon = "inline-start")
                    <span>${localizer.localize("common.delete")}</span>
                </button>
            </form>
        @endif
    </div>

    @if(deleteErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${deleteErrorMessage}</section>
        </div>
    @endif
</section>
