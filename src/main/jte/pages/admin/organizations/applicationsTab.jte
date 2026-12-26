@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.organization.application.OrganizationApplicationsView
@import com.yigitucun.warden.organization.application.OrganizationApplicationsView.OrganizationApplicationItem
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.organization.domain.ThirdPartyAccessPolicy
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param OrganizationApplicationsView applicationsView

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId();
}

<div class="space-y-6">
    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
        <div class="space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.applications.policy.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.applications.policy.description")}</p>
        </div>

        <form method="post" action="${baseUrl}/applications/policy" class="space-y-5">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

            <fieldset class="fieldset">
                <legend data-variant="label">${localizer.localize("admin.organizations.applications.thirdParty.label")}</legend>
                <p>${localizer.localize("admin.organizations.applications.thirdParty.help")}</p>
                <div role="radiogroup" class="grid gap-3 md:grid-cols-2">
                    <label for="org-third-party-block" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="org-third-party-block-label">${localizer.localize("admin.organizations.applications.thirdParty.BLOCK")}</strong>
                                <span id="org-third-party-block-description">${localizer.localize("admin.organizations.applications.thirdParty.BLOCK.help")}</span>
                            </span>
                            <input type="radio"
                                   class="input"
                                   id="org-third-party-block"
                                   name="thirdPartyAccessPolicy"
                                   value="${ThirdPartyAccessPolicy.BLOCK.name()}"
                                   checked="${applicationsView.thirdPartyAccessPolicy() == ThirdPartyAccessPolicy.BLOCK}"
                                   aria-labelledby="org-third-party-block-label"
                                   aria-describedby="org-third-party-block-description" />
                        </span>
                    </label>
                    <label for="org-third-party-allow" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="org-third-party-allow-label">${localizer.localize("admin.organizations.applications.thirdParty.ALLOW")}</strong>
                                <span id="org-third-party-allow-description">${localizer.localize("admin.organizations.applications.thirdParty.ALLOW.help")}</span>
                            </span>
                            <input type="radio"
                                   class="input"
                                   id="org-third-party-allow"
                                   name="thirdPartyAccessPolicy"
                                   value="${ThirdPartyAccessPolicy.ALLOW.name()}"
                                   checked="${applicationsView.thirdPartyAccessPolicy() == ThirdPartyAccessPolicy.ALLOW}"
                                   aria-labelledby="org-third-party-allow-label"
                                   aria-describedby="org-third-party-allow-description" />
                        </span>
                    </label>
                </div>
            </fieldset>

            <div class="field-separator"><hr role="separator" /></div>

            <label for="org-per-app-access" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="org-per-app-access-label">${localizer.localize("admin.organizations.applications.perApp.label")}</strong>
                        <span id="org-per-app-access-description">${localizer.localize("admin.organizations.applications.perApp.help")}</span>
                    </span>
                    <input id="org-per-app-access"
                           type="checkbox"
                           role="switch"
                           class="input"
                           name="perAppAccessEnabled"
                           value="true"
                           checked="${applicationsView.perAppAccessEnabled()}"
                           aria-labelledby="org-per-app-access-label"
                           aria-describedby="org-per-app-access-description" />
                </span>
            </label>

            <div class="flex items-center justify-end">
                <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
            </div>
        </form>
    </section>

    <div class="space-y-4">
        <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div class="space-y-0.5">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.applications.assigned.title")}</h2>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.applications.assigned.description")}</p>
            </div>
            <button type="button"
                    class="btn shrink-0 self-start sm:self-auto"
                    data-variant="primary"
                    data-open-dialog="add-org-app-dialog"
                    disabled="${applicationsView.availableApplications().isEmpty()}">
                @template.tag.icon(name = "plus", dataIcon = "inline-start")
                <span>${localizer.localize("admin.organizations.applications.action.add")}</span>
            </button>
        </div>

        @if(applicationsView.assignedApplications().isEmpty())
            @template.components.empty_state(
                iconName = "app-window",
                title = localizer.text("admin.organizations.applications.empty.title"),
                description = localizer.text("admin.organizations.applications.empty.description"),
                action = @`
                    @if(!applicationsView.availableApplications().isEmpty())
                        <button type="button" class="btn" data-variant="outline" data-open-dialog="add-org-app-dialog">
                            @template.tag.icon(name = "plus", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.organizations.applications.action.add")}</span>
                        </button>
                    @endif
                `
            )
        @else
            <div class="rounded-xl border bg-card overflow-hidden">
                <div class="table-container" tabindex="0">
                    <table class="table">
                        <thead>
                            <tr>
                                <th scope="col" class="text-left">${localizer.localize("admin.organizations.applications.table.application")}</th>
                                <th scope="col" class="text-left">${localizer.localize("admin.organizations.applications.table.ownership")}</th>
                                <th scope="col" class="text-left">${localizer.localize("admin.organizations.applications.table.effectiveStatus")}</th>
                                <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                            </tr>
                        </thead>
                        <tbody>
                            @for(OrganizationApplicationItem item : applicationsView.assignedApplications())
                                !{OAuth2Client client = item.client();}
                                <tr>
                                    <td class="text-left align-middle">
                                        <div class="flex flex-col gap-0.5 min-w-0">
                                            <a href="/admin/realms/${realm.name()}/clients/${client.id().toString()}" class="font-medium text-foreground hover:underline truncate">
                                                ${client.clientName()}
                                            </a>
                                            <code class="text-xs font-mono text-muted-foreground truncate">${client.clientId()}</code>
                                        </div>
                                    </td>
                                    <td class="text-left align-middle whitespace-nowrap">
                                        <span class="badge" data-variant="secondary">
                                            ${localizer.localize(client.firstParty() ? "admin.clients.ownership.firstParty" : "admin.clients.ownership.thirdParty")}
                                        </span>
                                    </td>
                                    <td class="text-left align-middle whitespace-nowrap">
                                        @if(item.allowed())
                                            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("admin.organizations.applications.status.allowed")}`)
                                        @else
                                            @template.tag.statusBadge(variant = "danger", label = @`${localizer.localize("admin.organizations.applications.status.blocked")}`)
                                        @endif
                                    </td>
                                    <td class="text-right align-middle whitespace-nowrap">
                                        <form method="post"
                                              action="${baseUrl}/applications/${client.id().toString()}/delete"
                                              data-confirm-title="${localizer.text("admin.organizations.applications.confirm.removeTitle")}"
                                              data-confirm-message="${localizer.text("admin.organizations.applications.confirm.remove", client.clientName())}"
                                              data-confirm-label="${localizer.text("common.remove")}"
                                              class="inline">
                                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                            <button type="submit" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.remove")} ${client.clientName()}">
                                                @template.tag.icon(name = "trash", className = "size-4 shrink-0 text-destructive")
                                            </button>
                                        </form>
                                    </td>
                                </tr>
                            @endfor
                        </tbody>
                    </table>
                </div>
            </div>
        @endif
    </div>

    <dialog id="add-org-app-dialog" class="dialog" aria-labelledby="add-org-app-title">
        <div class="sm:max-w-md">
            <header>
                <h2 id="add-org-app-title">${localizer.localize("admin.organizations.applications.modal.addTitle")}</h2>
                <p>${localizer.localize("admin.organizations.applications.modal.addDescription")}</p>
            </header>
            <section class="overflow-y-auto">
                <form id="add-org-app-form" method="post" action="${baseUrl}/applications" class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <div class="space-y-2">
                        <label for="org-add-app-select" class="label">${localizer.localize("admin.organizations.applications.table.application")}</label>
                        <select id="org-add-app-select" name="clientId" class="select w-full" required>
                            @for(OAuth2Client client : applicationsView.availableApplications())
                                <option value="${client.id().toString()}">${client.clientName()} (${client.clientId()})</option>
                            @endfor
                        </select>
                    </div>
                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-close-dialog="add-org-app-dialog">${localizer.localize("common.cancel")}</button>
                <button type="submit" form="add-org-app-form" class="btn" data-variant="primary">${localizer.localize("admin.organizations.applications.action.add")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-close-dialog="add-org-app-dialog">
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>
</div>
