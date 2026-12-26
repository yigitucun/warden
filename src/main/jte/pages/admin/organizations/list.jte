@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.organization.application.OrganizationPage
@import com.yigitucun.warden.organization.application.OrganizationSummary
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String activeTab = "organizations"
@param OrganizationPage organizationPage
@param List<OAuth2Client> m2mClients = List.of()
@param String searchQuery = ""
@param String statusMessage = null
@param String errorMessage = null

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations";
    boolean isM2mTab = "m2m".equals(activeTab);
}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.organizations.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.organizations.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.description", realm.name())}</p>
                </div>
                @if(!isM2mTab)
                    <a href="${baseUrl}/new" class="btn shrink-0 self-start sm:self-auto" data-variant="primary">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.organizations.action.create")}</span>
                    </a>
                @endif
            </div>

            <div class="border-b border-border overflow-x-auto">
                <nav aria-label="${localizer.text("admin.organizations.listTabs.aria")}" class="tabs h-auto pb-1.5 min-w-max gap-4" data-variant="line">
                    <a href="${baseUrl}?tab=organizations"
                       aria-current="${!isM2mTab ? "page" : null}"
                       class="px-1 py-2">
                        <span>${localizer.localize("admin.organizations.listTab.organizations")}</span>
                    </a>
                    <a href="${baseUrl}?tab=m2m"
                       aria-current="${isM2mTab ? "page" : null}"
                       class="px-1 py-2">
                        <span>${localizer.localize("admin.organizations.listTab.m2mAny")}</span>
                    </a>
                </nav>
            </div>

            @if(errorMessage != null && !errorMessage.isBlank())
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            @if(statusMessage != null && !statusMessage.isBlank())
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                    <section>${statusMessage}</section>
                </div>
            @endif

            @if(isM2mTab)
                <div class="space-y-4">
                    <div role="alert" class="alert">
                        @template.tag.icon(name = "alert-triangle")
                        <h2>${localizer.localize("admin.organizations.m2mAny.warning.title")}</h2>
                        <section>${localizer.localize("admin.organizations.m2mAny.warning.description")}</section>
                    </div>

                    @if(m2mClients.isEmpty())
                        @template.components.empty_state(
                            iconName = "cpu",
                            title = localizer.text("admin.organizations.m2mAny.empty.title"),
                            description = localizer.text("admin.organizations.m2mAny.empty.description"),
                            action = @`
                                <a href="/admin/realms/${realm.name()}/clients" class="btn" data-variant="outline">
                                    <span>${localizer.localize("admin.organizations.m2mAny.empty.action")}</span>
                                </a>
                            `
                        )
                    @else
                        <div class="rounded-xl border bg-card overflow-hidden">
                            <div class="table-container" tabindex="0">
                                <table class="table">
                                    <thead>
                                        <tr>
                                            <th scope="col" class="text-left">${localizer.localize("admin.organizations.m2m.table.application")}</th>
                                            <th scope="col" class="text-left">${localizer.localize("admin.organizations.m2m.table.status")}</th>
                                            <th scope="col" class="text-right">${localizer.localize("admin.organizations.m2mAny.table.anyOrgAccess")}</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        @for(OAuth2Client client : m2mClients)
                                            !{String switchId = "any-org-m2m-" + client.id().toString();}
                                            <tr>
                                                <td class="text-left align-middle">
                                                    <div class="flex flex-col gap-0.5 min-w-0">
                                                        <a href="/admin/realms/${realm.name()}/clients/${client.id().toString()}"
                                                           class="font-medium text-foreground hover:underline truncate">
                                                            ${client.clientName()}
                                                        </a>
                                                        <code class="text-xs font-mono text-muted-foreground truncate">${client.clientId()}</code>
                                                    </div>
                                                </td>
                                                <td class="text-left align-middle whitespace-nowrap">
                                                    @if(client.enabled())
                                                        @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                                                    @else
                                                        @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                                    @endif
                                                </td>
                                                <td class="text-right align-middle whitespace-nowrap">
                                                    <form method="post"
                                                          action="${baseUrl}/m2m-any/${client.id().toString()}"
                                                          class="inline-flex items-center justify-end gap-2">
                                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                        <label for="${switchId}" class="sr-only">
                                                            ${localizer.localize("admin.organizations.m2mAny.toggleLabel", client.clientName())}
                                                        </label>
                                                        <input id="${switchId}"
                                                               type="checkbox"
                                                               role="switch"
                                                               class="input"
                                                               name="allowAnyOrgM2m"
                                                               value="true"
                                                               checked="${client.allowAnyOrgM2m()}"
                                                               data-auto-submit="true" />
                                                        <button type="submit" class="btn" data-variant="outline" data-size="sm">
                                                            ${localizer.localize("common.save")}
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
            @else
                <div class="space-y-4">
                    @if(organizationPage.items().isEmpty() && searchQuery.isEmpty())
                        @template.components.empty_state(
                            iconName = "building-2",
                            title = localizer.text("admin.organizations.empty.title"),
                            description = localizer.text("admin.organizations.empty.description", realm.name()),
                            action = @`
                                <a href="${baseUrl}/new" class="btn" data-variant="outline">
                                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                                    <span>${localizer.localize("admin.organizations.action.create")}</span>
                                </a>
                            `
                        )
                    @else
                        <form method="get"
                              action="${baseUrl}"
                              class="flex flex-col gap-2 sm:flex-row sm:items-center">
                            <input type="hidden" name="tab" value="organizations">
                            <input type="hidden" name="size" value="${organizationPage.pageSize()}">
                            <label for="organizations-search" class="sr-only">${localizer.localize("admin.organizations.filter.placeholder")}</label>
                            <div class="input-group w-full sm:max-w-sm">
                                <input id="organizations-search"
                                       type="search"
                                       name="q"
                                       value="${searchQuery}"
                                       placeholder="${localizer.text("admin.organizations.filter.placeholder")}">
                                <span data-align="start" aria-hidden="true">
                                    @template.tag.icon(name = "search", className = "size-4 shrink-0")
                                </span>
                            </div>
                            <div class="flex items-center gap-2">
                                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.organizations.filter.apply")}</button>
                                @if(!searchQuery.isEmpty())
                                    <a href="${baseUrl}?size=${organizationPage.pageSize()}" class="btn" data-variant="ghost">
                                        ${localizer.localize("admin.organizations.filter.clear")}
                                    </a>
                                @endif
                            </div>
                        </form>

                        @if(organizationPage.items().isEmpty())
                            @template.components.empty_state(
                                iconName = "building-2",
                                title = localizer.text("admin.organizations.emptySearch.title"),
                                description = localizer.text("admin.organizations.emptySearch.description", searchQuery)
                            )
                        @else
                            <div class="rounded-xl border bg-card overflow-hidden">
                                <div class="table-container" tabindex="0">
                                    <table class="table">
                                        <thead>
                                            <tr>
                                                <th scope="col" class="text-left">${localizer.localize("admin.organizations.table.organization")}</th>
                                                <th scope="col" class="text-left hidden md:table-cell">${localizer.localize("admin.organizations.table.publicId")}</th>
                                                <th scope="col" class="text-right">${localizer.localize("admin.organizations.table.members")}</th>
                                                <th scope="col" class="text-right hidden sm:table-cell">${localizer.localize("admin.organizations.table.groups")}</th>
                                                <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.organizations.table.roles")}</th>
                                                <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.organizations.table.domains")}</th>
                                                <th scope="col" class="text-right hidden xl:table-cell">${localizer.localize("common.createdAt")}</th>
                                                <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            @for(OrganizationSummary org : organizationPage.items())
                                                !{String orgUrl = baseUrl + "/" + org.publicId();}
                                                !{String orgDomId = org.publicId();}
                                                <tr>
                                                    <td class="text-left align-middle">
                                                        <div class="flex flex-col gap-0.5 min-w-0">
                                                            <a href="${orgUrl}" class="font-medium text-foreground hover:underline truncate">
                                                                ${org.displayName()}
                                                            </a>
                                                            <span class="font-mono text-xs text-muted-foreground truncate">${org.name()}</span>
                                                        </div>
                                                    </td>
                                                    <td class="text-left align-middle hidden md:table-cell whitespace-nowrap">
                                                        <span class="inline-flex items-center gap-1">
                                                            <code class="rounded-md bg-muted px-2 py-0.5 font-mono text-xs text-foreground/90">${org.publicId()}</code>
                                                            <button type="button"
                                                                    class="btn shrink-0"
                                                                    data-variant="ghost"
                                                                    data-size="icon-xs"
                                                                    data-copy-value="${org.publicId()}"
                                                                    data-copied-label="${localizer.text("common.copied")}"
                                                                    aria-label="${localizer.text("common.copy")} ${org.publicId()}"
                                                                    title="${localizer.text("common.copy")}">
                                                                @template.tag.icon(name = "copy")
                                                            </button>
                                                        </span>
                                                    </td>
                                                    <td class="text-right align-middle text-sm text-foreground tabular-nums whitespace-nowrap">${org.memberCount()}</td>
                                                    <td class="text-right align-middle text-sm text-foreground tabular-nums whitespace-nowrap hidden sm:table-cell">${org.groupCount()}</td>
                                                    <td class="text-right align-middle text-sm text-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">${org.roleCount()}</td>
                                                    <td class="text-right align-middle text-sm text-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">${org.domainCount()}</td>
                                                    <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden xl:table-cell">${AdminLayoutModel.formatTimestamp(org.createdAt())}</td>
                                                    <td class="text-right align-middle whitespace-nowrap">
                                                        <div id="org-actions-${orgDomId}" class="dropdown-menu">
                                                            <button type="button"
                                                                    id="org-actions-${orgDomId}-trigger"
                                                                    class="btn"
                                                                    data-variant="ghost"
                                                                    data-size="icon-sm"
                                                                    aria-haspopup="menu"
                                                                    aria-controls="org-actions-${orgDomId}-menu"
                                                                    aria-expanded="false"
                                                                    aria-label="${localizer.text("common.actions")}">
                                                                @template.tag.icon(name = "more-horizontal")
                                                            </button>
                                                            <div id="org-actions-${orgDomId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[10rem]">
                                                                <div role="menu" id="org-actions-${orgDomId}-menu" aria-labelledby="org-actions-${orgDomId}-trigger">
                                                                    <a href="${orgUrl}" role="menuitem">
                                                                        <span>${localizer.localize("admin.organizations.action.manage")}</span>
                                                                    </a>
                                                                    <hr role="separator" />
                                                                    <form method="post"
                                                                          action="${orgUrl}/delete"
                                                                          data-confirm-title="${localizer.text("admin.organizations.danger.deleteTitle")}"
                                                                          data-confirm-message="${localizer.text("admin.organizations.danger.confirm", org.displayName())}"
                                                                          data-confirm-label="${localizer.text("common.delete")}"
                                                                          class="w-full">
                                                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                                        <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                                                                            <span>${localizer.localize("common.delete")}</span>
                                                                        </button>
                                                                    </form>
                                                                </div>
                                                            </div>
                                                        </div>
                                                    </td>
                                                </tr>
                                            @endfor
                                        </tbody>
                                    </table>
                                </div>

                                <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                                    !{
                                        int orgFrom = organizationPage.totalItems() == 0 ? 0 : (organizationPage.page() * organizationPage.pageSize()) + 1;
                                        int orgTo = organizationPage.totalItems() == 0 ? 0 : orgFrom + organizationPage.items().size() - 1;
                                    }
                                    <p class="text-xs text-muted-foreground tabular-nums">
                                        ${localizer.localize("admin.organizations.pagination.summary", orgFrom, orgTo, organizationPage.totalItems())}
                                    </p>
                                    <div class="flex items-center gap-2">
                                        @if(organizationPage.hasPrevious())
                                            <a href="${baseUrl}?page=${organizationPage.page() - 1}&size=${organizationPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                                               class="btn"
                                               data-variant="outline">
                                                ${localizer.localize("admin.organizations.pagination.previous")}
                                            </a>
                                        @else
                                            <button type="button" class="btn" data-variant="outline" disabled>
                                                ${localizer.localize("admin.organizations.pagination.previous")}
                                            </button>
                                        @endif
                                        @if(organizationPage.hasNext())
                                            <a href="${baseUrl}?page=${organizationPage.page() + 1}&size=${organizationPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                                               class="btn"
                                               data-variant="outline">
                                                ${localizer.localize("admin.organizations.pagination.next")}
                                            </a>
                                        @else
                                            <button type="button" class="btn" data-variant="outline" disabled>
                                                ${localizer.localize("admin.organizations.pagination.next")}
                                            </button>
                                        @endif
                                    </div>
                                </div>
                            </div>
                        @endif
                    @endif
                </div>
            @endif
        </div>
    `
)
