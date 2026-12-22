@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.email.domain.RealmSmtpSettings
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmSmtpSettings settings
@param String smtpErrorMessage = null
@param String smtpStatusMessage = null
@param String testRecipient = ""
@param String testErrorMessage = null
@param String testStatusMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.email.title"),
    content = @`
        <div class="max-w-4xl mx-auto space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.email.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.email.description", realm.name())}</p>
            </div>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.email.section.smtp.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.email.section.smtp.description")}</p>
                </div>
                @template.pages.admin.email.smtpForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    settings = settings,
                    smtpErrorMessage = smtpErrorMessage,
                    smtpStatusMessage = smtpStatusMessage
                )
            </section>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.email.section.test.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.email.section.test.description")}</p>
                </div>
                @template.pages.admin.email.testEmailForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    testRecipient = testRecipient,
                    testErrorMessage = testErrorMessage,
                    testStatusMessage = testStatusMessage
                )
            </section>
        </div>
    `
)
