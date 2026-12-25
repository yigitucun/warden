@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2ApplicationType
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param AdminClientForm form
@param String createErrorMessage = null

!{
    String selectedType = (form.applicationType() == null || form.applicationType().isBlank())
            ? OAuth2ApplicationType.REGULAR_WEB.name()
            : form.applicationType();
}

<form id="create-client-modal-form"
      data-create-client-modal-form="true"
      method="post"
      action="/admin/realms/${realm.name()}/clients"
      hx-post="/admin/realms/${realm.name()}/clients"
      hx-target="#create-client-modal-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-5 min-w-0">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
    <input type="hidden" name="quickCreate" value="true">

    @if(createErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive" data-dialog-error="true">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${createErrorMessage}</section>
        </div>
    @endif

    <div class="grid gap-4 sm:grid-cols-2 min-w-0">
        <div class="space-y-2 min-w-0">
            <label for="modal-client-name" class="label">
                <span>${localizer.localize("admin.clients.field.clientName")}</span>
                <span class="text-destructive" aria-hidden="true">*</span>
            </label>
            <input id="modal-client-name"
                   name="clientName"
                   type="text"
                   value="${form.clientName()}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.clients.field.clientNamePlaceholder")}"
                   data-client-name-slug-source="modal-client-id"
                   required
                   maxlength="255"
                   autocomplete="off"
                   autofocus>
        </div>

        <div class="space-y-2 min-w-0">
            <label for="modal-client-id" class="label">${localizer.localize("admin.clients.field.clientId")}</label>
            <input id="modal-client-id"
                   name="clientId"
                   type="text"
                   value="${form.clientId()}"
                   class="input w-full font-mono text-xs"
                   placeholder="${localizer.text("admin.clients.field.clientIdPlaceholder")}"
                   aria-describedby="modal-client-id-help"
                   data-client-id-slug-target="true"
                   data-slug-manual="${!form.clientId().isEmpty() ? "true" : null}"
                   required
                   maxlength="128"
                   autocomplete="off">
            <p id="modal-client-id-help" class="text-xs text-muted-foreground break-words">
                ${localizer.localize("admin.clients.createModal.clientIdHelp")}
            </p>
        </div>
    </div>

    <div class="flex items-start justify-between gap-4 rounded-lg bg-muted/40 px-3.5 py-3 min-w-0">
        <div class="space-y-0.5 min-w-0">
            <label for="modal-third-party" class="text-sm font-medium text-foreground cursor-pointer">
                ${localizer.localize("admin.clients.createModal.thirdParty.label")}
            </label>
            <p class="text-xs text-muted-foreground break-words">
                ${localizer.localize("admin.clients.createModal.thirdParty.help")}
            </p>
        </div>
        <label for="modal-third-party" class="inline-flex items-center shrink-0 pt-0.5 cursor-pointer">
            <input id="modal-third-party"
                   type="checkbox"
                   role="switch"
                   class="input shrink-0"
                   name="thirdParty"
                   value="true"
                   checked="${!form.firstParty()}"
                   aria-label="${localizer.text("admin.clients.createModal.thirdParty.label")}">
        </label>
    </div>

    <fieldset class="space-y-2.5 min-w-0">
        <legend class="label">${localizer.localize("admin.clients.createModal.chooseType")}</legend>

        <div class="grid gap-2.5 sm:grid-cols-2 min-w-0" data-radio-card-group="applicationType">
            <label class="warden-radio-card gap-2" data-radio-card data-checked="${OAuth2ApplicationType.NATIVE.name().equals(selectedType) ? "true" : "false"}">
                <input type="radio"
                       class="sr-only"
                       name="applicationType"
                       value="${OAuth2ApplicationType.NATIVE.name()}"
                       checked="${OAuth2ApplicationType.NATIVE.name().equals(selectedType)}">
                <span class="flex items-center gap-2 text-sm font-medium text-foreground">
                    @template.tag.icon(name = "smartphone", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="break-words">${localizer.localize("admin.clients.createModal.type.NATIVE.title")}</span>
                </span>
                <span class="block text-xs text-muted-foreground break-words">
                    ${localizer.localize("admin.clients.createModal.type.NATIVE.desc")}
                </span>
                <span class="block font-mono text-[11px] text-muted-foreground/80 break-words">
                    ${localizer.localize("admin.clients.createModal.type.NATIVE.examples")}
                </span>
            </label>

            <label class="warden-radio-card gap-2" data-radio-card data-checked="${OAuth2ApplicationType.SPA.name().equals(selectedType) ? "true" : "false"}">
                <input type="radio"
                       class="sr-only"
                       name="applicationType"
                       value="${OAuth2ApplicationType.SPA.name()}"
                       checked="${OAuth2ApplicationType.SPA.name().equals(selectedType)}">
                <span class="flex items-center gap-2 text-sm font-medium text-foreground">
                    @template.tag.icon(name = "app-window", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="break-words">${localizer.localize("admin.clients.createModal.type.SPA.title")}</span>
                </span>
                <span class="block text-xs text-muted-foreground break-words">
                    ${localizer.localize("admin.clients.createModal.type.SPA.desc")}
                </span>
                <span class="block font-mono text-[11px] text-muted-foreground/80 break-words">
                    ${localizer.localize("admin.clients.createModal.type.SPA.examples")}
                </span>
            </label>

            <label class="warden-radio-card gap-2" data-radio-card data-checked="${OAuth2ApplicationType.REGULAR_WEB.name().equals(selectedType) ? "true" : "false"}">
                <input type="radio"
                       class="sr-only"
                       name="applicationType"
                       value="${OAuth2ApplicationType.REGULAR_WEB.name()}"
                       checked="${OAuth2ApplicationType.REGULAR_WEB.name().equals(selectedType)}">
                <span class="flex items-center gap-2 text-sm font-medium text-foreground">
                    @template.tag.icon(name = "globe", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="break-words">${localizer.localize("admin.clients.createModal.type.REGULAR_WEB.title")}</span>
                </span>
                <span class="block text-xs text-muted-foreground break-words">
                    ${localizer.localize("admin.clients.createModal.type.REGULAR_WEB.desc")}
                </span>
                <span class="block font-mono text-[11px] text-muted-foreground/80 break-words">
                    ${localizer.localize("admin.clients.createModal.type.REGULAR_WEB.examples")}
                </span>
            </label>

            <label class="warden-radio-card gap-2" data-radio-card data-checked="${OAuth2ApplicationType.M2M.name().equals(selectedType) ? "true" : "false"}">
                <input type="radio"
                       class="sr-only"
                       name="applicationType"
                       value="${OAuth2ApplicationType.M2M.name()}"
                       checked="${OAuth2ApplicationType.M2M.name().equals(selectedType)}">
                <span class="flex items-center gap-2 text-sm font-medium text-foreground">
                    @template.tag.icon(name = "cpu", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="break-words">${localizer.localize("admin.clients.createModal.type.M2M.title")}</span>
                </span>
                <span class="block text-xs text-muted-foreground break-words">
                    ${localizer.localize("admin.clients.createModal.type.M2M.desc")}
                </span>
                <span class="block font-mono text-[11px] text-muted-foreground/80 break-words">
                    ${localizer.localize("admin.clients.createModal.type.M2M.examples")}
                </span>
            </label>
        </div>

        <div data-radio-card-group="applicationType">
            <label class="warden-radio-card flex-row items-start sm:items-center gap-3 py-2.5 px-3.5"
                   data-radio-card
                   data-checked="${OAuth2ApplicationType.GENERIC.name().equals(selectedType) ? "true" : "false"}">
                <input type="radio"
                       class="sr-only"
                       name="applicationType"
                       value="${OAuth2ApplicationType.GENERIC.name()}"
                       checked="${OAuth2ApplicationType.GENERIC.name().equals(selectedType)}">
                @template.tag.icon(name = "sliders-horizontal", className = "size-4 shrink-0 mt-0.5 sm:mt-0 text-muted-foreground")
                <span class="min-w-0 space-y-0.5">
                    <span class="block text-sm font-medium text-foreground break-words">${localizer.localize("admin.clients.createModal.type.GENERIC.title")}</span>
                    <span class="block text-xs text-muted-foreground break-words">${localizer.localize("admin.clients.createModal.type.GENERIC.desc")}</span>
                </span>
            </label>
        </div>
    </fieldset>

    <footer class="flex items-center justify-end gap-2 pt-2">
        <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.create")}</button>
    </footer>
</form>
