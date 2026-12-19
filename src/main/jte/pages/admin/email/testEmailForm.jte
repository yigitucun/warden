@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String testRecipient = ""
@param String testErrorMessage = null
@param String testStatusMessage = null

<form id="realm-test-email-form"
      method="post"
      action="/admin/realms/${realm.name()}/email/test"
      hx-post="/admin/realms/${realm.name()}/email/test"
      hx-target="#realm-test-email-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      hx-disabled-elt="find button[type='submit']"
      class="space-y-4">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(testErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${testErrorMessage}</section>
        </div>
    @endif

    @if(testStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${testStatusMessage}</section>
        </div>
    @endif

    <div class="flex flex-col gap-3 sm:flex-row sm:items-end">
        <div class="flex-1 max-w-md space-y-2">
            <label for="test-email-recipient" class="label">${localizer.localize("admin.email.field.testRecipient")}</label>
            <input id="test-email-recipient"
                   name="recipient"
                   type="email"
                   value="${testRecipient}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.email.field.testRecipientPlaceholder")}"
                   required
                   autocomplete="off">
        </div>
        <button type="submit" class="btn shrink-0" data-variant="outline">
            @template.tag.icon(name = "mail", dataIcon = "inline-start")
            <span>${localizer.localize("admin.email.action.sendTest")}</span>
        </button>
    </div>
</form>
