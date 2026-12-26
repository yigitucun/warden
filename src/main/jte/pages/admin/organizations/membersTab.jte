@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import java.util.List
@import java.util.Set
@import java.util.UUID
@import java.util.stream.Collectors
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.organization.application.OrganizationMemberPage
@import com.yigitucun.warden.organization.application.OrganizationMemberView
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.organization.domain.OrganizationRole
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param OrganizationMemberPage memberPage
@param List<OrganizationRole> orgRoles = List.of()
@param String searchQuery = ""

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId();
}

<div class="space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <form method="get" action="${baseUrl}" class="flex flex-col gap-2 sm:flex-row sm:items-center flex-1">
            <input type="hidden" name="tab" value="members">
            <input type="hidden" name="size" value="${memberPage.pageSize()}">
            <label for="org-members-search" class="sr-only">${localizer.localize("admin.organizations.members.filter.placeholder")}</label>
            <div class="input-group w-full sm:max-w-sm">
                <input id="org-members-search"
                       type="search"
                       name="q"
                       value="${searchQuery}"
                       placeholder="${localizer.text("admin.organizations.members.filter.placeholder")}">
                <span data-align="start" aria-hidden="true">
                    @template.tag.icon(name = "search", className = "size-4 shrink-0")
                </span>
            </div>
            <div class="flex items-center gap-2">
                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.organizations.filter.apply")}</button>
                @if(!searchQuery.isEmpty())
                    <a href="${baseUrl}?tab=members" class="btn" data-variant="ghost">${localizer.localize("admin.organizations.filter.clear")}</a>
                @endif
            </div>
        </form>

        <button type="button"
                class="btn shrink-0 self-start sm:self-auto"
                data-variant="primary"
                data-open-dialog="add-org-member-dialog">
            @template.tag.icon(name = "user-plus", dataIcon = "inline-start")
            <span>${localizer.localize("admin.organizations.members.action.add")}</span>
        </button>
    </div>

    @if(memberPage.items().isEmpty())
        @if(searchQuery.isEmpty())
            @template.components.empty_state(
                iconName = "users",
                title = localizer.text("admin.organizations.members.empty.title"),
                description = localizer.text("admin.organizations.members.empty.description"),
                action = @`
                    <button type="button" class="btn" data-variant="outline" data-open-dialog="add-org-member-dialog">
                        @template.tag.icon(name = "user-plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.organizations.members.action.add")}</span>
                    </button>
                `
            )
        @else
            @template.components.empty_state(
                iconName = "users",
                title = localizer.text("admin.organizations.members.emptySearch.title"),
                description = localizer.text("admin.organizations.members.emptySearch.description", searchQuery)
            )
        @endif
    @else
        <div class="rounded-xl border bg-card overflow-hidden">
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.organizations.members.table.user")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.organizations.members.table.roles")}</th>
                            <th scope="col" class="text-right hidden md:table-cell">${localizer.localize("admin.organizations.members.table.joinedAt")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(OrganizationMemberView member : memberPage.items())
                            !{String userId = member.user().id().toString();}
                            <tr>
                                <td class="text-left align-middle">
                                    <div class="flex flex-col gap-0.5 min-w-0">
                                        <a href="/admin/realms/${realm.name()}/users/${userId}" class="font-medium text-foreground hover:underline truncate">
                                            ${member.user().username()}
                                        </a>
                                        @if(member.user().email() != null && !member.user().email().isBlank())
                                            <span class="text-xs text-muted-foreground truncate">${member.user().email()}</span>
                                        @endif
                                    </div>
                                </td>
                                <td class="text-left align-middle">
                                    @if(member.directRoles().isEmpty() && member.inheritedRoles().isEmpty())
                                        <span class="text-xs text-muted-foreground">—</span>
                                    @else
                                        <div class="flex flex-wrap gap-1">
                                            @for(OrganizationRole role : member.directRoles())
                                                <span class="badge" data-variant="secondary">${role.name()}</span>
                                            @endfor
                                            @for(OrganizationRole role : member.inheritedRoles())
                                                <span class="badge" data-variant="outline" title="${localizer.text("admin.organizations.members.role.inheritedHint")}">
                                                    ${role.name()} &middot; ${localizer.localize("admin.organizations.members.role.inherited")}
                                                </span>
                                            @endfor
                                        </div>
                                    @endif
                                </td>
                                <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden md:table-cell">
                                    ${AdminLayoutModel.formatTimestamp(member.joinedAt())}
                                </td>
                                <td class="text-right align-middle whitespace-nowrap">
                                    <div class="inline-flex items-center justify-end gap-1.5">
                                        <button type="button"
                                                class="btn"
                                                data-variant="outline"
                                                data-size="sm"
                                                data-open-dialog="edit-member-roles-dialog-${userId}">
                                            ${localizer.localize("admin.organizations.members.action.editRoles")}
                                        </button>
                                        <form method="post"
                                              action="${baseUrl}/members/${userId}/delete"
                                              data-confirm-title="${localizer.text("admin.organizations.members.confirm.removeTitle")}"
                                              data-confirm-message="${localizer.text("admin.organizations.members.confirm.remove", member.user().username())}"
                                              data-confirm-label="${localizer.text("common.remove")}"
                                              class="inline">
                                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                            <button type="submit" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.remove")} ${member.user().username()}">
                                                @template.tag.icon(name = "trash", className = "size-4 shrink-0 text-destructive")
                                            </button>
                                        </form>
                                    </div>
                                </td>
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>

            <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                !{
                    int memFrom = memberPage.totalItems() == 0 ? 0 : (memberPage.page() * memberPage.pageSize()) + 1;
                    int memTo = memberPage.totalItems() == 0 ? 0 : memFrom + memberPage.items().size() - 1;
                }
                <p class="text-xs text-muted-foreground tabular-nums">
                    ${localizer.localize("admin.organizations.pagination.summary", memFrom, memTo, memberPage.totalItems())}
                </p>
                <div class="flex items-center gap-2">
                    @if(memberPage.hasPrevious())
                        <a href="${baseUrl}?tab=members&page=${memberPage.page() - 1}&size=${memberPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                           class="btn"
                           data-variant="outline">
                            ${localizer.localize("admin.organizations.pagination.previous")}
                        </a>
                    @else
                        <button type="button" class="btn" data-variant="outline" disabled>${localizer.localize("admin.organizations.pagination.previous")}</button>
                    @endif
                    @if(memberPage.hasNext())
                        <a href="${baseUrl}?tab=members&page=${memberPage.page() + 1}&size=${memberPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                           class="btn"
                           data-variant="outline">
                            ${localizer.localize("admin.organizations.pagination.next")}
                        </a>
                    @else
                        <button type="button" class="btn" data-variant="outline" disabled>${localizer.localize("admin.organizations.pagination.next")}</button>
                    @endif
                </div>
            </div>
        </div>
    @endif

    <dialog id="add-org-member-dialog"
            class="dialog"
            aria-labelledby="add-org-member-title">
        <div class="sm:max-w-lg">
            <header>
                <h2 id="add-org-member-title">${localizer.localize("admin.organizations.members.modal.addTitle")}</h2>
                <p>${localizer.localize("admin.organizations.members.modal.addDescription")}</p>
            </header>
            <section class="overflow-y-auto space-y-4">
                <div class="space-y-1.5">
                    <label for="member-candidate-search" class="label">${localizer.localize("admin.organizations.members.modal.searchLabel")}</label>
                    <div class="input-group w-full">
                        <input id="member-candidate-search"
                               type="search"
                               name="q"
                               autocomplete="off"
                               data-org-candidates-search="true"
                               placeholder="${localizer.text("admin.organizations.members.modal.searchPlaceholder")}"
                               hx-get="${baseUrl}/members/candidates"
                               hx-trigger="input changed delay:300ms, search, warden:org-candidates-load"
                               hx-target="#org-member-candidates"
                               hx-indicator="#org-member-candidate-spinner, #org-member-candidates"
                               hx-swap="innerHTML">
                        <span data-align="start" aria-hidden="true">
                            @template.tag.icon(name = "search", className = "size-4 shrink-0")
                        </span>
                        <span id="org-member-candidate-spinner"
                              data-align="end"
                              class="warden-search-spinner text-muted-foreground"
                              aria-hidden="true">
                            @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                        </span>
                    </div>
                </div>

                <form id="add-org-member-form" method="post" action="${baseUrl}/members" class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                    <div id="org-member-candidates" class="min-h-[6rem] warden-search-target">
                        <p class="text-xs text-muted-foreground py-4 text-center">${localizer.localize("admin.organizations.members.modal.loadingCandidates")}</p>
                    </div>

                    @if(!orgRoles.isEmpty())
                        <div class="border-t pt-4 space-y-2">
                            <p class="text-sm font-medium text-foreground">${localizer.localize("admin.organizations.members.modal.assignRoles")}</p>
                            <div class="grid gap-2 sm:grid-cols-2">
                                @for(OrganizationRole role : orgRoles)
                                    <label class="flex items-center gap-2 text-sm text-foreground">
                                        <input type="checkbox" class="input shrink-0" name="roleIds" value="${role.id().toString()}">
                                        <span class="truncate">${role.name()}</span>
                                    </label>
                                @endfor
                            </div>
                        </div>
                    @endif
                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-close-dialog="add-org-member-dialog">${localizer.localize("common.cancel")}</button>
                <button type="submit" form="add-org-member-form" class="btn" data-variant="primary">${localizer.localize("admin.organizations.members.action.add")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-close-dialog="add-org-member-dialog">
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>

    @for(OrganizationMemberView member : memberPage.items())
        !{
            String userId = member.user().id().toString();
            Set<UUID> directRoleIds = member.directRoles().stream().map(OrganizationRole::id).collect(Collectors.toSet());
        }
        <dialog id="edit-member-roles-dialog-${userId}"
                class="dialog"
                aria-labelledby="edit-member-roles-title-${userId}">
            <div class="sm:max-w-md">
                <header>
                    <h2 id="edit-member-roles-title-${userId}">${localizer.localize("admin.organizations.members.modal.editRolesTitle", member.user().username())}</h2>
                    <p>${localizer.localize("admin.organizations.members.modal.editRolesDescription")}</p>
                </header>
                <section class="overflow-y-auto">
                    <form id="edit-member-roles-form-${userId}" method="post" action="${baseUrl}/members/${userId}/roles" class="space-y-3">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        @if(orgRoles.isEmpty())
                            <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.roles.noneDefined")}</p>
                        @else
                            <div class="space-y-2">
                                @for(OrganizationRole role : orgRoles)
                                    <label class="flex items-start gap-2.5 text-sm text-foreground">
                                        <input type="checkbox"
                                               class="input shrink-0 mt-0.5"
                                               name="roleIds"
                                               value="${role.id().toString()}"
                                               checked="${directRoleIds.contains(role.id())}">
                                        <span class="min-w-0">
                                            <span class="block font-medium">${role.name()}</span>
                                            @if(role.description() != null && !role.description().isBlank())
                                                <span class="block text-xs text-muted-foreground">${role.description()}</span>
                                            @endif
                                        </span>
                                    </label>
                                @endfor
                            </div>
                        @endif
                    </form>
                </section>
                <footer>
                    <button type="button" class="btn" data-variant="outline" data-close-dialog="edit-member-roles-dialog-${userId}">${localizer.localize("common.cancel")}</button>
                    <button type="submit" form="edit-member-roles-form-${userId}" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
                </footer>
                <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-close-dialog="edit-member-roles-dialog-${userId}">
                    @template.tag.icon(name = "close")
                </button>
            </div>
        </dialog>
    @endfor
</div>
