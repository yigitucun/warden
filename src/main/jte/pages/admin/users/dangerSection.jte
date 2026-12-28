@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param String deleteErrorMessage = null

<section id="user-danger-section" class="rounded-xl border border-destructive/50 bg-card p-5 sm:p-6 space-y-4">
    <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div class="space-y-1 min-w-0">
            <h2 class="text-base font-semibold tracking-tight text-destructive">${localizer.localize("admin.users.detail.danger.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.danger.description")}</p>
        </div>

        <form method="post"
              action="/admin/realms/${realm.name()}/users/${user.id().toString()}/delete"
              hx-delete="/admin/realms/${realm.name()}/users/${user.id().toString()}"
              hx-target="#user-danger-section"
              hx-swap="outerHTML"
              hx-disinherit="hx-target hx-swap"
              hx-confirm="${localizer.text("admin.users.detail.danger.confirm", user.username())}"
              data-confirm-title="${localizer.text("admin.users.detail.danger.deleteTitle")}"
              data-confirm-label="${localizer.text("common.delete")}"
              class="shrink-0">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <button type="submit" class="btn" data-variant="destructive">
                @template.tag.icon(name = "trash", dataIcon = "inline-start")
                <span>${localizer.localize("common.delete")}</span>
            </button>
        </form>
    </div>

    @if(deleteErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${deleteErrorMessage}</section>
        </div>
    @endif
</section>
