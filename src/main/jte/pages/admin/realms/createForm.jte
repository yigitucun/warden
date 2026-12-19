@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param String name = ""
@param String displayName = ""
@param String errorMessage = null

<form id="create-realm-form"
      method="post"
      action="/admin/realms"
      hx-post="/admin/realms"
      hx-target="#create-realm-form"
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
        <label for="realm-name" class="label">${localizer.localize("admin.realms.field.name")}</label>
        <input id="realm-name"
               name="name"
               type="text"
               value="${name}"
               class="input w-full font-mono text-xs"
               placeholder="${localizer.text("admin.realms.field.namePlaceholder")}"
               aria-describedby="realm-name-help"
               required
               maxlength="64"
               pattern="[a-z0-9]+(?:-[a-z0-9]+)*"
               autocomplete="off"
               autofocus>
        <p id="realm-name-help" class="text-xs text-muted-foreground">${localizer.localize("admin.realms.field.nameHelp")}</p>
    </div>

    <div class="space-y-2">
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

    <div class="flex items-center justify-end gap-2 pt-2">
        <a href="/admin/realms" class="btn" data-variant="outline">${localizer.localize("common.cancel")}</a>
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.create")}</button>
    </div>
</form>
