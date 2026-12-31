@import java.util.List
@import java.util.Locale
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.invitation.application.InvitationPage
@import com.yigitucun.warden.organization.application.OrganizationApplicationsView
@import com.yigitucun.warden.organization.application.OrganizationConnectionsView
@import com.yigitucun.warden.organization.application.OrganizationGroupView
@import com.yigitucun.warden.organization.application.OrganizationM2mView
@import com.yigitucun.warden.organization.application.OrganizationMemberPage
@import com.yigitucun.warden.organization.application.OrganizationRoleSummary
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.organization.domain.OrganizationDomain
@import com.yigitucun.warden.organization.domain.OrganizationMetadataEntry
@import com.yigitucun.warden.organization.domain.OrganizationRole
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param String activeTab = "overview"
@param String searchQuery = ""
@param List<OrganizationMetadataEntry> metadata = List.of()
@param OrganizationMemberPage memberPage = null
@param List<OrganizationRole> orgRoles = List.of()
@param List<OrganizationRoleSummary> roleSummaries = List.of()
@param List<OrganizationGroupView> linkedGroups = List.of()
@param List<Group> groupCandidates = List.of()
@param InvitationPage invitationPage = null
@param boolean emailProviderEnabled = false
@param boolean templateEnabled = false
@param OrganizationConnectionsView connectionsView = null
@param OrganizationApplicationsView applicationsView = null
@param List<OrganizationDomain> domains = List.of()
@param OrganizationM2mView m2mView = null
@param long activeOrgScimTokenCount = 0
@param String statusMessage = null
@param String errorMessage = null

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId();
    String monogramSource = (organization.displayName() != null && !organization.displayName().isBlank())
            ? organization.displayName().trim()
            : organization.name();
    String monogram = monogramSource.isEmpty() ? "?" : monogramSource.substring(0, 1).toUpperCase(Locale.ROOT);
    boolean hasSafeLogo = organization.logoUrl() != null && !organization.logoUrl().isBlank()
            && (organization.logoUrl().startsWith("https://")
                    || (organization.logoUrl().startsWith("/") && !organization.logoUrl().startsWith("//")));
}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = organization.displayName(),
    content = @`
        <div class="max-w-5xl mx-auto space-y-6">
            <div class="space-y-3">
                <a href="/admin/realms/${realm.name()}/organizations" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.organizations.action.backToList")}</span>
                </a>
                <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between min-w-0">
                    <div class="flex min-w-0 items-center gap-3.5">
                        @if(hasSafeLogo)
                            <div class="size-12 shrink-0 rounded-lg border border-border bg-muted/60 flex items-center justify-center overflow-hidden p-1"
                                 data-org-header-logo-root="${organization.logoUrl()}">
                                <img alt="${organization.displayName()}"
                                     class="max-h-full max-w-full object-contain hidden"
                                     hidden
                                     data-org-logo-img>
                                <span class="text-lg font-semibold text-foreground uppercase select-none"
                                      data-org-logo-fallback
                                      aria-hidden="true">${monogram}</span>
                            </div>
                        @else
                            <div class="size-12 shrink-0 rounded-lg border border-border bg-muted/60 text-lg font-semibold text-foreground flex items-center justify-center uppercase select-none"
                                 aria-hidden="true">${monogram}</div>
                        @endif
                        <div class="min-w-0 flex flex-col gap-1">
                            <h1 class="text-2xl font-semibold tracking-tight leading-tight truncate">${organization.displayName()}</h1>
                            <div class="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-muted-foreground min-w-0">
                                <span>${localizer.localize("admin.organizations.field.publicId")}</span>
                                <span class="inline-flex items-center gap-1 max-w-full min-w-0">
                                    <code class="rounded-md bg-muted px-2 py-0.5 font-mono text-xs text-foreground/90 truncate">${organization.publicId()}</code>
                                    <button type="button"
                                            class="btn shrink-0"
                                            data-variant="ghost"
                                            data-size="icon-xs"
                                            data-copy-value="${organization.publicId()}"
                                            data-copied-label="${localizer.text("common.copied")}"
                                            aria-label="${localizer.text("common.copy")} ${localizer.text("admin.organizations.field.publicId")}"
                                            title="${localizer.text("common.copy")}">
                                        @template.tag.icon(name = "copy")
                                    </button>
                                </span>
                                <span aria-hidden="true">&bull;</span>
                                <span class="font-mono text-xs truncate">${organization.name()}</span>
                            </div>
                        </div>
                    </div>
                    @if(layout.canEditActiveRealm())
                        <a href="/admin/realms/${realm.name()}/scim?organizationId=${organization.id().toString()}"
                           class="btn shrink-0 self-start sm:self-center"
                           data-variant="outline">
                            @template.tag.icon(name = "arrow-left-right", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.organizations.action.manageScim")}</span>
                            @if(activeOrgScimTokenCount > 0)
                                <span class="badge tabular-nums" data-variant="secondary">${activeOrgScimTokenCount}</span>
                            @endif
                        </a>
                    @endif
                </div>

                <div class="border-b border-border overflow-x-auto pt-1">
                    <nav aria-label="${localizer.text("admin.organizations.tabs.aria")}" class="tabs h-auto pb-1.5 min-w-max gap-4" data-variant="line">
                        <a href="${baseUrl}?tab=overview" aria-current="${"overview".equals(activeTab) ? "page" : null}" class="px-1 py-2">
                            <span>${localizer.localize("admin.organizations.tab.overview")}</span>
                        </a>
                        <a href="${baseUrl}?tab=members" aria-current="${"members".equals(activeTab) ? "page" : null}" class="px-1 py-2">
                            <span>${localizer.localize("admin.organizations.tab.members")}</span>
                        </a>
                        <a href="${baseUrl}?tab=groups" aria-current="${"groups".equals(activeTab) ? "page" : null}" class="px-1 py-2">
                            <span>${localizer.localize("admin.organizations.tab.groups")}</span>
                        </a>
                        <a href="${baseUrl}?tab=roles" aria-current="${"roles".equals(activeTab) ? "page" : null}" class="px-1 py-2">
                            <span>${localizer.localize("admin.organizations.tab.roles")}</span>
                        </a>
                        <a href="${baseUrl}?tab=invitations" aria-current="${"invitations".equals(activeTab) ? "page" : null}" class="px-1 py-2">
                            <span>${localizer.localize("admin.organizations.tab.invitations")}</span>
                        </a>
                        <a href="${baseUrl}?tab=connections" aria-current="${"connections".equals(activeTab) ? "page" : null}" class="px-1 py-2">
                            <span>${localizer.localize("admin.organizations.tab.connections")}</span>
                        </a>
                        <a href="${baseUrl}?tab=applications" aria-current="${"applications".equals(activeTab) ? "page" : null}" class="px-1 py-2">
                            <span>${localizer.localize("admin.organizations.tab.applications")}</span>
                        </a>
                        <a href="${baseUrl}?tab=domains" aria-current="${"domains".equals(activeTab) ? "page" : null}" class="px-1 py-2">
                            <span>${localizer.localize("admin.organizations.tab.domains")}</span>
                        </a>
                        <a href="${baseUrl}?tab=m2m" aria-current="${"m2m".equals(activeTab) ? "page" : null}" class="px-1 py-2">
                            <span>${localizer.localize("admin.organizations.tab.m2m")}</span>
                        </a>
                    </nav>
                </div>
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

            @if("members".equals(activeTab))
                @template.pages.admin.organizations.membersTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    organization = organization,
                    memberPage = memberPage,
                    orgRoles = orgRoles,
                    searchQuery = searchQuery
                )
            @elseif("groups".equals(activeTab))
                @template.pages.admin.organizations.groupsTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    organization = organization,
                    linkedGroups = linkedGroups,
                    groupCandidates = groupCandidates,
                    orgRoles = orgRoles
                )
            @elseif("roles".equals(activeTab))
                @template.pages.admin.organizations.rolesTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    organization = organization,
                    roleSummaries = roleSummaries
                )
            @elseif("invitations".equals(activeTab))
                @template.pages.admin.organizations.invitationsTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    organization = organization,
                    invitationPage = invitationPage,
                    emailProviderEnabled = emailProviderEnabled,
                    templateEnabled = templateEnabled
                )
            @elseif("connections".equals(activeTab))
                @template.pages.admin.organizations.connectionsTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    organization = organization,
                    connectionsView = connectionsView
                )
            @elseif("applications".equals(activeTab))
                @template.pages.admin.organizations.applicationsTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    organization = organization,
                    applicationsView = applicationsView
                )
            @elseif("domains".equals(activeTab))
                @template.pages.admin.organizations.domainsTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    organization = organization,
                    domains = domains
                )
            @elseif("m2m".equals(activeTab))
                @template.pages.admin.organizations.m2mTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    organization = organization,
                    m2mView = m2mView
                )
            @else
                @template.pages.admin.organizations.overviewTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    organization = organization,
                    metadata = metadata
                )
            @endif
        </div>
    `
)
