@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.email.domain.EmailTemplateKey
@import com.yigitucun.warden.email.domain.RealmEmailTemplate
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<RealmEmailTemplate> templates
@param boolean smtpEnabled

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.emailTemplates.title"),
    content = @`
        <div class="max-w-5xl mx-auto space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.emailTemplates.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.emailTemplates.description", realm.name())}</p>
            </div>

            @if(!smtpEnabled)
                <div role="alert" class="alert">
                    @template.tag.icon(name = "alert-triangle")
                    <h2>${localizer.localize("admin.emailTemplates.smtpWarning.title")}</h2>
                    <section>
                        <p>
                            ${localizer.localize("admin.emailTemplates.smtpWarning.description")}
                            <a href="/admin/realms/${realm.name()}/email">${localizer.localize("admin.emailTemplates.smtpWarning.link")}</a>
                        </p>
                    </section>
                </div>
            @endif

            <div class="card py-0 gap-0 overflow-hidden">
                <div class="table-container px-0!">
                    <table class="table">
                        <thead>
                            <tr>
                                <th class="text-left">${localizer.localize("admin.emailTemplates.col.template")}</th>
                                <th class="text-right w-36">${localizer.localize("admin.emailTemplates.col.status")}</th>
                            </tr>
                        </thead>
                        <tbody>
                            @for(RealmEmailTemplate template : templates)
                                !{EmailTemplateKey key = template.templateKey();}
                                !{String detailUrl = "/admin/realms/" + realm.name() + "/email-templates/" + key.name();}
                                <tr data-row-href="${detailUrl}" class="cursor-pointer transition-colors hover:bg-muted/40">
                                    <td class="align-middle">
                                        <div class="flex items-center gap-3 min-w-0">
                                            <span class="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50 text-foreground">
                                                @template.tag.icon(name = key.iconName(), className = "size-4 shrink-0")
                                            </span>
                                            <div class="min-w-0 space-y-0.5">
                                                <a href="${detailUrl}"
                                                   class="block text-sm font-medium text-foreground hover:underline underline-offset-4 truncate">
                                                    ${localizer.localize(key.titleKey())}
                                                </a>
                                                <p class="text-xs text-muted-foreground truncate">
                                                    ${localizer.localize(key.flowNoteKey())}
                                                </p>
                                            </div>
                                        </div>
                                    </td>
                                    <td class="align-middle text-right">
                                        @if(template.enabled())
                                            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                                        @else
                                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                        @endif
                                    </td>
                                </tr>
                            @endfor
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    `
)
