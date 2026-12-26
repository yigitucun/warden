@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.organization.domain.OrganizationDomain
@import com.yigitucun.warden.organization.domain.OrganizationDomainStatus
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param List<OrganizationDomain> domains = List.of()

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId();
}

<div class="space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div class="space-y-0.5">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.domains.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.domains.description")}</p>
        </div>
        <button type="button"
                class="btn shrink-0 self-start sm:self-auto"
                data-variant="primary"
                data-open-dialog="add-org-domain-dialog">
            @template.tag.icon(name = "plus", dataIcon = "inline-start")
            <span>${localizer.localize("admin.organizations.domains.action.add")}</span>
        </button>
    </div>

    @if(domains.isEmpty())
        @template.components.empty_state(
            iconName = "globe",
            title = localizer.text("admin.organizations.domains.empty.title"),
            description = localizer.text("admin.organizations.domains.empty.description"),
            action = @`
                <button type="button" class="btn" data-variant="outline" data-open-dialog="add-org-domain-dialog">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.organizations.domains.action.add")}</span>
                </button>
            `
        )
    @else
        <div class="space-y-4">
            @for(OrganizationDomain domain : domains)
                !{
                    String domainId = domain.id().toString();
                    String statusVariant = switch (domain.status()) {
                        case VERIFIED -> "success";
                        case FAILED -> "danger";
                        case PENDING -> "warning";
                    };
                    String statusKey = "admin.organizations.domains.status." + domain.status().name();
                }
                <section class="rounded-xl border bg-card p-5 space-y-4">
                    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <div class="flex flex-wrap items-center gap-2 min-w-0">
                            @template.tag.icon(name = "globe", className = "size-4 shrink-0 text-muted-foreground")
                            <span class="font-mono text-sm font-semibold text-foreground break-all">${domain.domain()}</span>
                            @template.tag.statusBadge(variant = statusVariant, label = @`${localizer.localize(statusKey)}`)
                        </div>
                        <div class="flex flex-wrap items-center gap-2 shrink-0">
                            <form method="post" action="${baseUrl}/domains/${domainId}/verify">
                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                <button type="submit" class="btn" data-variant="outline" data-size="sm">
                                    @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                                    <span>${localizer.localize("admin.organizations.domains.action.verify")}</span>
                                </button>
                            </form>
                            <form method="post"
                                  action="${baseUrl}/domains/${domainId}/delete"
                                  data-confirm-title="${localizer.text("admin.organizations.domains.confirm.deleteTitle")}"
                                  data-confirm-message="${localizer.text("admin.organizations.domains.confirm.delete", domain.domain())}"
                                  data-confirm-label="${localizer.text("common.delete")}">
                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                <button type="submit" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.delete")} ${domain.domain()}">
                                    @template.tag.icon(name = "trash", className = "size-4 shrink-0 text-destructive")
                                </button>
                            </form>
                        </div>
                    </div>

                    @if(!domain.isVerified())
                        <div class="rounded-lg border bg-muted/40 p-4 space-y-3">
                            <p class="text-xs font-medium text-foreground">${localizer.localize("admin.organizations.domains.dns.instructions")}</p>
                            <dl class="grid gap-3 md:grid-cols-2">
                                <div class="space-y-1 min-w-0">
                                    <dt class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.domains.dns.recordName")}</dt>
                                    <dd class="flex items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-1.5 min-w-0">
                                        <code class="font-mono text-xs text-foreground break-all select-all">${domain.txtRecordName()}</code>
                                        <button type="button"
                                                class="btn shrink-0"
                                                data-variant="ghost"
                                                data-size="icon-xs"
                                                data-copy-value="${domain.txtRecordName()}"
                                                data-copied-label="${localizer.text("common.copied")}"
                                                aria-label="${localizer.text("common.copy")} ${localizer.text("admin.organizations.domains.dns.recordName")}"
                                                title="${localizer.text("common.copy")}">
                                            @template.tag.icon(name = "copy")
                                        </button>
                                    </dd>
                                </div>
                                <div class="space-y-1 min-w-0">
                                    <dt class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.domains.dns.recordValue")}</dt>
                                    <dd class="flex items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-1.5 min-w-0">
                                        <code class="font-mono text-xs text-foreground break-all select-all">${domain.txtRecordValue()}</code>
                                        <button type="button"
                                                class="btn shrink-0"
                                                data-variant="ghost"
                                                data-size="icon-xs"
                                                data-copy-value="${domain.txtRecordValue()}"
                                                data-copied-label="${localizer.text("common.copied")}"
                                                aria-label="${localizer.text("common.copy")} ${localizer.text("admin.organizations.domains.dns.recordValue")}"
                                                title="${localizer.text("common.copy")}">
                                            @template.tag.icon(name = "copy")
                                        </button>
                                    </dd>
                                </div>
                            </dl>
                        </div>
                    @endif

                    <div class="border-t pt-4">
                        <form method="post" action="${baseUrl}/domains/${domainId}/discovery" class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <div class="space-y-0.5 min-w-0">
                                <label for="org-domain-discovery-${domainId}" class="text-sm font-medium text-foreground">
                                    ${localizer.localize("admin.organizations.domains.discovery.label")}
                                </label>
                                <p class="text-xs text-muted-foreground">
                                    @if(domain.isVerified())
                                        ${localizer.localize("admin.organizations.domains.discovery.help")}
                                    @else
                                        ${localizer.localize("admin.organizations.domains.discovery.requiresVerification")}
                                    @endif
                                </p>
                            </div>
                            <div class="flex items-center gap-2 shrink-0">
                                <input id="org-domain-discovery-${domainId}"
                                       type="checkbox"
                                       role="switch"
                                       class="input"
                                       name="discoveryEnabled"
                                       value="true"
                                       checked="${domain.discoveryEnabled()}"
                                       disabled="${!domain.isVerified()}"
                                       data-auto-submit="true" />
                                <button type="submit" class="btn" data-variant="outline" data-size="sm" disabled="${!domain.isVerified()}">
                                    ${localizer.localize("common.save")}
                                </button>
                            </div>
                        </form>
                    </div>
                </section>
            @endfor
        </div>
    @endif

    <dialog id="add-org-domain-dialog" class="dialog" aria-labelledby="add-org-domain-title">
        <div class="sm:max-w-md">
            <header>
                <h2 id="add-org-domain-title">${localizer.localize("admin.organizations.domains.modal.addTitle")}</h2>
                <p>${localizer.localize("admin.organizations.domains.modal.addDescription")}</p>
            </header>
            <section class="overflow-y-auto">
                <form id="add-org-domain-form" method="post" action="${baseUrl}/domains" class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <div class="space-y-2">
                        <label for="org-domain-input" class="label">${localizer.localize("admin.organizations.domains.field.domain")}</label>
                        <input id="org-domain-input"
                               name="domain"
                               type="text"
                               class="input w-full font-mono text-xs"
                               placeholder="${localizer.text("admin.organizations.domains.field.domainPlaceholder")}"
                               required
                               autocomplete="off">
                    </div>
                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-close-dialog="add-org-domain-dialog">${localizer.localize("common.cancel")}</button>
                <button type="submit" form="add-org-domain-form" class="btn" data-variant="primary">${localizer.localize("admin.organizations.domains.action.add")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-close-dialog="add-org-domain-dialog">
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>
</div>
