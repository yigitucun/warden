@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmAttackProtection settings
@param int disposableDomainCount = 0

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.attackProtection.signup.title"),
    content = @`
        <form method="post"
              action="/admin/realms/${realm.name()}/attack-protection/signup-protection"
              class="max-w-4xl mx-auto space-y-6">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

            <div class="space-y-3">
                <a href="/admin/realms/${realm.name()}/attack-protection" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.attackProtection.action.backToOverview")}</span>
                </a>
                <div class="space-y-1">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.attackProtection.signup.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.signup.description")}</p>
                </div>
            </div>

            <section class="rounded-xl border border-border bg-card overflow-hidden">
                <div class="border-b border-border px-5 py-4 sm:px-6 flex items-center justify-between gap-4">
                    <div class="space-y-0.5">
                        <h2 class="text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.signup.identifiers.title")}</h2>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.signup.identifiers.description")}</p>
                    </div>
                    <a href="/admin/realms/${realm.name()}/access-rules" class="btn shrink-0" data-variant="outline">
                        ${localizer.localize("admin.accessRules.action.manage")}
                    </a>
                </div>
                <div class="divide-y divide-border">
                    <label for="block-disposable-emails" class="flex items-start justify-between gap-4 px-5 py-4 sm:px-6 cursor-pointer">
                        <span class="min-w-0 space-y-0.5">
                            <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.signup.disposable.label")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.signup.disposable.help", disposableDomainCount)}</span>
                        </span>
                        <input id="block-disposable-emails"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0 mt-0.5"
                               name="blockDisposableEmails"
                               value="true"
                               checked="${settings.blockDisposableEmails()}">
                    </label>

                    <label for="block-email-subaddresses" class="flex items-start justify-between gap-4 px-5 py-4 sm:px-6 cursor-pointer">
                        <span class="min-w-0 space-y-0.5">
                            <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.signup.subaddress.label")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.signup.subaddress.help")}</span>
                        </span>
                        <input id="block-email-subaddresses"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0 mt-0.5"
                               name="blockEmailSubaddresses"
                               value="true"
                               checked="${settings.blockEmailSubaddresses()}">
                    </label>

                    <label for="prevent-user-enumeration" class="flex items-start justify-between gap-4 px-5 py-4 sm:px-6 cursor-pointer">
                        <span class="min-w-0 space-y-0.5">
                            <span class="block text-sm font-medium text-foreground">${localizer.localize("admin.attackProtection.signup.enumeration.label")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.attackProtection.signup.enumeration.help")}</span>
                        </span>
                        <input id="prevent-user-enumeration"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0 mt-0.5"
                               name="preventUserEnumeration"
                               value="true"
                               checked="${settings.preventUserEnumeration()}">
                    </label>
                </div>
            </section>

            <div class="flex items-center justify-end">
                <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
            </div>
        </form>
    `
)
