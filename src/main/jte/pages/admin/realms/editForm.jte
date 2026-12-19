@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String displayName
@param String editErrorMessage = null
@param String editStatusMessage = null

<form id="edit-realm-form"
      method="post"
      action="/admin/realms/${realm.name()}"
      hx-post="/admin/realms/${realm.name()}"
      hx-target="#edit-realm-form"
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

    <div class="max-w-md space-y-2">
        <label for="realm-display-name" class="label">${localizer.localize("admin.realms.field.displayName")}</label>
        <input id="realm-display-name"
               name="displayName"
               type="text"
               value="${displayName}"
               class="input w-full"
               placeholder="${localizer.text("admin.realms.field.displayNamePlaceholder")}"
               required
               autocomplete="off">
    </div>

    <div class="flex items-center justify-end pt-2">
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
    </div>
</form>
