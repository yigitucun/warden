@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String name = ""
@param String displayName = ""
@param String errorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.organizations.create.title"),
    content = @`
        <div class="max-w-2xl mx-auto space-y-6">
            <div class="space-y-2">
                <a href="/admin/realms/${realm.name()}/organizations" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.organizations.action.backToList")}</span>
                </a>
                <div class="space-y-1">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.organizations.create.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.create.description", realm.name())}</p>
                </div>
            </div>

            <div class="rounded-xl border bg-card p-5 sm:p-6">
                <form method="post" action="/admin/realms/${realm.name()}/organizations" class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                    @if(errorMessage != null && !errorMessage.isBlank())
                        <div role="alert" class="alert" data-variant="destructive">
                            @template.tag.icon(name = "alert-circle")
                            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                            <section>${errorMessage}</section>
                        </div>
                    @endif

                    <div class="space-y-2">
                        <label for="org-name" class="label">${localizer.localize("admin.organizations.field.name")}</label>
                        <input id="org-name"
                               name="name"
                               type="text"
                               value="${name}"
                               class="input w-full font-mono text-xs"
                               placeholder="${localizer.text("admin.organizations.field.namePlaceholder")}"
                               aria-describedby="org-name-help"
                               required
                               maxlength="64"
                               autocomplete="off"
                               autofocus>
                        <p id="org-name-help" class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.field.nameHelp")}</p>
                    </div>

                    <div class="space-y-2">
                        <label for="org-display-name" class="label">${localizer.localize("admin.organizations.field.displayName")}</label>
                        <input id="org-display-name"
                               name="displayName"
                               type="text"
                               value="${displayName}"
                               class="input w-full"
                               placeholder="${localizer.text("admin.organizations.field.displayNamePlaceholder")}"
                               required
                               maxlength="120"
                               autocomplete="off">
                    </div>

                    <div class="flex items-center justify-end gap-2 pt-2">
                        <a href="/admin/realms/${realm.name()}/organizations" class="btn" data-variant="outline">${localizer.localize("common.cancel")}</a>
                        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.create")}</button>
                    </div>
                </form>
            </div>
        </div>
    `
)
