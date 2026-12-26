@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.organization.application.OrganizationM2mView
@import com.yigitucun.warden.organization.application.OrganizationM2mView.OrganizationM2mClientItem
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param OrganizationM2mView m2mView

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId();
    List<OrganizationM2mClientItem> authorizedItems = m2mView.clients().stream()
            .filter(item -> item.explicitGrant() || item.allowAnyOrgM2m())
            .toList();
    List<OrganizationM2mClientItem> availableItems = m2mView.clients().stream()
            .filter(item -> !item.explicitGrant())
            .toList();
}

<div class="space-y-4">
    <div role="status" class="alert">
        @template.tag.icon(name = "info")
        <h2>${localizer.localize("admin.organizations.m2m.banner.title")}</h2>
        <section>
            <span>${localizer.localize("admin.organizations.m2m.banner.description")}</span>
            <a href="/admin/realms/${realm.name()}/organizations?tab=m2m" class="ms-1.5 font-medium underline underline-offset-4">
                ${localizer.localize("admin.organizations.m2m.banner.manageAnyOrg")}
            </a>
        </section>
    </div>

    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div class="space-y-0.5">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.m2m.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.m2m.description")}</p>
        </div>
        <button type="button"
                class="btn shrink-0 self-start sm:self-auto"
                data-variant="primary"
                data-open-dialog="add-org-m2m-dialog"
                disabled="${availableItems.isEmpty()}">
            @template.tag.icon(name = "plus", dataIcon = "inline-start")
            <span>${localizer.localize("admin.organizations.m2m.action.add")}</span>
        </button>
    </div>

    @if(authorizedItems.isEmpty())
        @template.components.empty_state(
            iconName = "cpu",
            title = localizer.text("admin.organizations.m2m.empty.title"),
            description = localizer.text("admin.organizations.m2m.empty.description"),
            action = @`
                @if(!availableItems.isEmpty())
                    <button type="button" class="btn" data-variant="outline" data-open-dialog="add-org-m2m-dialog">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.organizations.m2m.action.add")}</span>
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
                            <th scope="col" class="text-left">${localizer.localize("admin.organizations.m2m.table.application")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.organizations.m2m.table.accessType")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.organizations.m2m.table.status")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(OrganizationM2mClientItem item : authorizedItems)
                            <tr>
                                <td class="text-left align-middle">
                                    <div class="flex flex-col gap-0.5 min-w-0">
                                        <a href="/admin/realms/${realm.name()}/clients/${item.client().id().toString()}" class="font-medium text-foreground hover:underline truncate">
                                            ${item.client().clientName()}
                                        </a>
                                        <code class="text-xs font-mono text-muted-foreground truncate">${item.client().clientId()}</code>
                                    </div>
                                </td>
                                <td class="text-left align-middle whitespace-nowrap">
                                    <div class="flex flex-wrap gap-1">
                                        @if(item.explicitGrant())
                                            <span class="badge" data-variant="secondary">${localizer.localize("admin.organizations.m2m.accessType.explicit")}</span>
                                        @endif
                                        @if(item.allowAnyOrgM2m())
                                            <span class="badge" data-variant="outline">${localizer.localize("admin.organizations.m2m.accessType.anyOrg")}</span>
                                        @endif
                                    </div>
                                </td>
                                <td class="text-left align-middle whitespace-nowrap">
                                    @if(item.effectiveAuthorized())
                                        @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("admin.organizations.applications.status.allowed")}`)
                                    @else
                                        @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                    @endif
                                </td>
                                <td class="text-right align-middle whitespace-nowrap">
                                    @if(item.explicitGrant())
                                        <form method="post"
                                              action="${baseUrl}/m2m/${item.client().id().toString()}/delete"
                                              data-confirm-title="${localizer.text("admin.organizations.m2m.confirm.removeTitle")}"
                                              data-confirm-message="${localizer.text("admin.organizations.m2m.confirm.remove", item.client().clientName())}"
                                              data-confirm-label="${localizer.text("common.remove")}"
                                              class="inline">
                                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                            <button type="submit" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.remove")} ${item.client().clientName()}">
                                                @template.tag.icon(name = "trash", className = "size-4 shrink-0 text-destructive")
                                            </button>
                                        </form>
                                    @else
                                        <a href="/admin/realms/${realm.name()}/organizations?tab=m2m" class="text-xs text-muted-foreground hover:underline">
                                            ${localizer.localize("admin.organizations.m2m.managedAtRealmLevel")}
                                        </a>
                                    @endif
                                </td>
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>
        </div>
    @endif

    <dialog id="add-org-m2m-dialog" class="dialog" aria-labelledby="add-org-m2m-title">
        <div class="sm:max-w-md">
            <header>
                <h2 id="add-org-m2m-title">${localizer.localize("admin.organizations.m2m.modal.addTitle")}</h2>
                <p>${localizer.localize("admin.organizations.m2m.modal.addDescription")}</p>
            </header>
            <section class="overflow-y-auto">
                <form id="add-org-m2m-form" method="post" action="${baseUrl}/m2m" class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <div class="space-y-2">
                        <label for="org-m2m-client-select" class="label">${localizer.localize("admin.organizations.m2m.table.application")}</label>
                        <select id="org-m2m-client-select" name="clientId" class="select w-full" required>
                            @for(OrganizationM2mClientItem available : availableItems)
                                <option value="${available.client().id().toString()}">${available.client().clientName()} (${available.client().clientId()})</option>
                            @endfor
                        </select>
                    </div>
                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-close-dialog="add-org-m2m-dialog">${localizer.localize("common.cancel")}</button>
                <button type="submit" form="add-org-m2m-form" class="btn" data-variant="primary">${localizer.localize("admin.organizations.m2m.action.add")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-close-dialog="add-org-m2m-dialog">
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>
</div>
