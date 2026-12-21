@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String name = ""
@param String description = ""
@param String errorMessage = null

<form id="create-group-form"
      method="post"
      action="/admin/realms/${realm.name()}/groups"
      hx-post="/admin/realms/${realm.name()}/groups"
      hx-target="#create-group-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-4">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(errorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${errorMessage}</section>
        </div>
    @endif

    <div class="space-y-2">
        <label for="group-name" class="label">${localizer.localize("admin.groups.field.name")}</label>
        <input id="group-name"
               name="name"
               type="text"
               value="${name}"
               class="input w-full font-mono text-xs"
               placeholder="${localizer.text("admin.groups.field.namePlaceholder")}"
               aria-describedby="group-name-help"
               required
               maxlength="64"
               autocomplete="off"
               autofocus>
        <p id="group-name-help" class="text-xs text-muted-foreground">${localizer.localize("admin.groups.field.nameHelp")}</p>
    </div>

    <div class="space-y-2">
        <label for="group-description" class="label">${localizer.localize("admin.groups.field.description")}</label>
        <input id="group-description"
               name="description"
               type="text"
               value="${description}"
               class="input w-full"
               placeholder="${localizer.text("admin.groups.field.descriptionPlaceholder")}"
               maxlength="255"
               autocomplete="off">
    </div>

    <div class="flex items-center justify-end gap-2 pt-2">
        <a href="/admin/realms/${realm.name()}/groups" class="btn" data-variant="outline">${localizer.localize("common.cancel")}</a>
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.create")}</button>
    </div>
</form>
