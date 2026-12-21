@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Group group
@param String name = ""
@param String description = ""
@param String editErrorMessage = null
@param String editStatusMessage = null

<form id="edit-group-form"
      method="post"
      action="/admin/realms/${realm.name()}/groups/${group.id().toString()}"
      hx-post="/admin/realms/${realm.name()}/groups/${group.id().toString()}"
      hx-target="#edit-group-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-4">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(editErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${editErrorMessage}</section>
        </div>
    @endif

    @if(editStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${editStatusMessage}</section>
        </div>
    @endif

    <div class="space-y-2">
        <label for="edit-group-name" class="label">${localizer.localize("admin.groups.field.name")}</label>
        <input id="edit-group-name"
               name="name"
               type="text"
               value="${name}"
               class="input w-full font-mono text-xs"
               placeholder="${localizer.text("admin.groups.field.namePlaceholder")}"
               aria-describedby="edit-group-name-help"
               required
               maxlength="64"
               autocomplete="off">
        <p id="edit-group-name-help" class="text-xs text-muted-foreground">${localizer.localize("admin.groups.field.nameHelp")}</p>
    </div>

    <div class="space-y-2">
        <label for="edit-group-description" class="label">${localizer.localize("admin.groups.field.description")}</label>
        <input id="edit-group-description"
               name="description"
               type="text"
               value="${description}"
               class="input w-full"
               placeholder="${localizer.text("admin.groups.field.descriptionPlaceholder")}"
               maxlength="255"
               autocomplete="off">
    </div>

    <div class="flex items-center justify-end pt-2">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
