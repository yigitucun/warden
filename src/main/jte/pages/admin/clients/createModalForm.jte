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

    <div class="field">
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
               required
               maxlength="255"
               autocomplete="off"
               autofocus>
    </div>

    <label for="modal-third-party" class="flex">
        <span class="field" data-orientation="horizontal">
            <span class="min-w-0">
                <strong id="modal-third-party-label">${localizer.localize("admin.clients.createModal.thirdParty.label")}</strong>
                <span id="modal-third-party-description">${localizer.localize("admin.clients.createModal.thirdParty.help")}</span>
            </span>
            <input id="modal-third-party"
                   type="checkbox"
                   role="switch"
                   class="input"
                   name="thirdParty"
                   value="true"
                   checked="${!form.firstParty()}"
                   aria-labelledby="modal-third-party-label"
                   aria-describedby="modal-third-party-description" />
        </span>
    </label>

    <fieldset class="fieldset min-w-0">
        <legend data-variant="label">${localizer.localize("admin.clients.createModal.chooseType")}</legend>

        <div role="radiogroup" class="grid gap-2.5 sm:grid-cols-2 min-w-0">
            <label for="modal-app-type-NATIVE" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="modal-app-type-NATIVE-label" class="flex items-center gap-2">
                            @template.tag.icon(name = "smartphone", className = "size-4 shrink-0 text-muted-foreground")
                            <span class="break-words">${localizer.localize("admin.clients.createModal.type.NATIVE.title")}</span>
                        </strong>
                        <span id="modal-app-type-NATIVE-description" class="flex flex-col gap-1">
                            <span class="break-words">${localizer.localize("admin.clients.createModal.type.NATIVE.desc")}</span>
                            <span class="font-mono text-[11px] text-muted-foreground/80 break-words">${localizer.localize("admin.clients.createModal.type.NATIVE.examples")}</span>
                        </span>
                    </span>
                    <input type="radio"
                           class="input"
                           id="modal-app-type-NATIVE"
                           name="applicationType"
                           value="${OAuth2ApplicationType.NATIVE.name()}"
                           checked="${OAuth2ApplicationType.NATIVE.name().equals(selectedType)}"
                           aria-labelledby="modal-app-type-NATIVE-label"
                           aria-describedby="modal-app-type-NATIVE-description" />
                </span>
            </label>

            <label for="modal-app-type-SPA" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="modal-app-type-SPA-label" class="flex items-center gap-2">
                            @template.tag.icon(name = "app-window", className = "size-4 shrink-0 text-muted-foreground")
                            <span class="break-words">${localizer.localize("admin.clients.createModal.type.SPA.title")}</span>
                        </strong>
                        <span id="modal-app-type-SPA-description" class="flex flex-col gap-1">
                            <span class="break-words">${localizer.localize("admin.clients.createModal.type.SPA.desc")}</span>
                            <span class="font-mono text-[11px] text-muted-foreground/80 break-words">${localizer.localize("admin.clients.createModal.type.SPA.examples")}</span>
                        </span>
                    </span>
                    <input type="radio"
                           class="input"
                           id="modal-app-type-SPA"
                           name="applicationType"
                           value="${OAuth2ApplicationType.SPA.name()}"
                           checked="${OAuth2ApplicationType.SPA.name().equals(selectedType)}"
                           aria-labelledby="modal-app-type-SPA-label"
                           aria-describedby="modal-app-type-SPA-description" />
                </span>
            </label>

            <label for="modal-app-type-REGULAR_WEB" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="modal-app-type-REGULAR_WEB-label" class="flex items-center gap-2">
                            @template.tag.icon(name = "globe", className = "size-4 shrink-0 text-muted-foreground")
                            <span class="break-words">${localizer.localize("admin.clients.createModal.type.REGULAR_WEB.title")}</span>
                        </strong>
                        <span id="modal-app-type-REGULAR_WEB-description" class="flex flex-col gap-1">
                            <span class="break-words">${localizer.localize("admin.clients.createModal.type.REGULAR_WEB.desc")}</span>
                            <span class="font-mono text-[11px] text-muted-foreground/80 break-words">${localizer.localize("admin.clients.createModal.type.REGULAR_WEB.examples")}</span>
                        </span>
                    </span>
                    <input type="radio"
                           class="input"
                           id="modal-app-type-REGULAR_WEB"
                           name="applicationType"
                           value="${OAuth2ApplicationType.REGULAR_WEB.name()}"
                           checked="${OAuth2ApplicationType.REGULAR_WEB.name().equals(selectedType)}"
                           aria-labelledby="modal-app-type-REGULAR_WEB-label"
                           aria-describedby="modal-app-type-REGULAR_WEB-description" />
                </span>
            </label>

            <label for="modal-app-type-M2M" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="modal-app-type-M2M-label" class="flex items-center gap-2">
                            @template.tag.icon(name = "cpu", className = "size-4 shrink-0 text-muted-foreground")
                            <span class="break-words">${localizer.localize("admin.clients.createModal.type.M2M.title")}</span>
                        </strong>
                        <span id="modal-app-type-M2M-description" class="flex flex-col gap-1">
                            <span class="break-words">${localizer.localize("admin.clients.createModal.type.M2M.desc")}</span>
                            <span class="font-mono text-[11px] text-muted-foreground/80 break-words">${localizer.localize("admin.clients.createModal.type.M2M.examples")}</span>
                        </span>
                    </span>
                    <input type="radio"
                           class="input"
                           id="modal-app-type-M2M"
                           name="applicationType"
                           value="${OAuth2ApplicationType.M2M.name()}"
                           checked="${OAuth2ApplicationType.M2M.name().equals(selectedType)}"
                           aria-labelledby="modal-app-type-M2M-label"
                           aria-describedby="modal-app-type-M2M-description" />
                </span>
            </label>

            <label for="modal-app-type-GENERIC" class="flex sm:col-span-2">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="modal-app-type-GENERIC-label" class="flex items-center gap-2">
                            @template.tag.icon(name = "sliders-horizontal", className = "size-4 shrink-0 text-muted-foreground")
                            <span class="break-words">${localizer.localize("admin.clients.createModal.type.GENERIC.title")}</span>
                        </strong>
                        <span id="modal-app-type-GENERIC-description" class="break-words">${localizer.localize("admin.clients.createModal.type.GENERIC.desc")}</span>
                    </span>
                    <input type="radio"
                           class="input"
                           id="modal-app-type-GENERIC"
                           name="applicationType"
                           value="${OAuth2ApplicationType.GENERIC.name()}"
                           checked="${OAuth2ApplicationType.GENERIC.name().equals(selectedType)}"
                           aria-labelledby="modal-app-type-GENERIC-label"
                           aria-describedby="modal-app-type-GENERIC-description" />
                </span>
            </label>
        </div>
    </fieldset>

    <footer class="flex items-center justify-end gap-2 pt-2">
        <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.create")}</button>
    </footer>
</form>
