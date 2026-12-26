@import java.util.List
@import java.util.Set
@import java.util.UUID
@import java.util.stream.Collectors
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.organization.application.OrganizationGroupView
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.organization.domain.OrganizationRole
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param List<OrganizationGroupView> linkedGroups = List.of()
@param List<Group> groupCandidates = List.of()
@param List<OrganizationRole> orgRoles = List.of()

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId();
}

<div class="space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div class="space-y-0.5">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.groups.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.groups.description")}</p>
        </div>
        <button type="button"
                class="btn shrink-0 self-start sm:self-auto"
                data-variant="primary"
                data-open-dialog="link-org-group-dialog"
                disabled="${groupCandidates.isEmpty()}">
            @template.tag.icon(name = "plus", dataIcon = "inline-start")
            <span>${localizer.localize("admin.organizations.groups.action.link")}</span>
        </button>
    </div>

    @if(linkedGroups.isEmpty())
        @template.components.empty_state(
            iconName = "groups",
            title = localizer.text("admin.organizations.groups.empty.title"),
            description = localizer.text("admin.organizations.groups.empty.description"),
            action = @`
                @if(!groupCandidates.isEmpty())
                    <button type="button" class="btn" data-variant="outline" data-open-dialog="link-org-group-dialog">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.organizations.groups.action.link")}</span>
                    </button>
                @else
                    <a href="/admin/realms/${realm.name()}/groups/new" class="btn" data-variant="outline">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.groups.action.create")}</span>
                    </a>
                @endif
            `
        )
    @else
        <div class="rounded-xl border bg-card overflow-hidden">
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.groups.table.group")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.groups.table.members")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.organizations.groups.table.orgRoles")}</th>
                            <th scope="col" class="text-right hidden md:table-cell">${localizer.localize("admin.organizations.groups.table.linkedAt")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(OrganizationGroupView gv : linkedGroups)
                            !{String groupId = gv.group().id().toString();}
                            <tr>
                                <td class="text-left align-middle">
                                    <a href="/admin/realms/${realm.name()}/groups/${groupId}" class="font-mono text-xs font-medium text-foreground hover:underline">
                                        ${gv.group().name()}
                                    </a>
                                </td>
                                <td class="text-right align-middle text-sm text-foreground tabular-nums whitespace-nowrap">${gv.memberCount()}</td>
                                <td class="text-left align-middle">
                                    @if(gv.orgRoles().isEmpty())
                                        <span class="text-xs text-muted-foreground">—</span>
                                    @else
                                        <div class="flex flex-wrap gap-1">
                                            @for(OrganizationRole role : gv.orgRoles())
                                                <span class="badge" data-variant="secondary">${role.name()}</span>
                                            @endfor
                                        </div>
                                    @endif
                                </td>
                                <td class="text-right align-middle text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden md:table-cell">
                                    ${AdminLayoutModel.formatTimestamp(gv.linkedAt())}
                                </td>
                                <td class="text-right align-middle whitespace-nowrap">
                                    <div class="inline-flex items-center justify-end gap-1.5">
                                        <button type="button"
                                                class="btn"
                                                data-variant="outline"
                                                data-size="sm"
                                                data-open-dialog="edit-group-roles-dialog-${groupId}">
                                            ${localizer.localize("admin.organizations.members.action.editRoles")}
                                        </button>
                                        <form method="post"
                                              action="${baseUrl}/groups/${groupId}/delete"
                                              data-confirm-title="${localizer.text("admin.organizations.groups.confirm.unlinkTitle")}"
                                              data-confirm-message="${localizer.text("admin.organizations.groups.confirm.unlink", gv.group().name())}"
                                              data-confirm-label="${localizer.text("admin.organizations.groups.action.unlink")}"
                                              class="inline">
                                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                            <button type="submit" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("admin.organizations.groups.action.unlink")} ${gv.group().name()}">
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
        </div>
    @endif

    <dialog id="link-org-group-dialog"
            class="dialog"
            aria-labelledby="link-org-group-title">
        <div class="sm:max-w-md">
            <header>
                <h2 id="link-org-group-title">${localizer.localize("admin.organizations.groups.modal.linkTitle")}</h2>
                <p>${localizer.localize("admin.organizations.groups.modal.linkDescription")}</p>
            </header>
            <section class="overflow-y-auto">
                <form id="link-org-group-form" method="post" action="${baseUrl}/groups" class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <div class="space-y-2">
                        <label for="org-link-group-select" class="label">${localizer.localize("admin.organizations.groups.field.group")}</label>
                        <select id="org-link-group-select" name="groupId" class="select w-full" required>
                            @for(Group candidate : groupCandidates)
                                <option value="${candidate.id().toString()}">${candidate.name()}</option>
                            @endfor
                        </select>
                    </div>
                    @if(!orgRoles.isEmpty())
                        <div class="space-y-2">
                            <p class="text-sm font-medium text-foreground">${localizer.localize("admin.organizations.members.modal.assignRoles")}</p>
                            <div class="space-y-2">
                                @for(OrganizationRole role : orgRoles)
                                    <label class="flex items-center gap-2 text-sm text-foreground">
                                        <input type="checkbox" class="input shrink-0" name="roleIds" value="${role.id().toString()}">
                                        <span>${role.name()}</span>
                                    </label>
                                @endfor
                            </div>
                        </div>
                    @endif
                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-close-dialog="link-org-group-dialog">${localizer.localize("common.cancel")}</button>
                <button type="submit" form="link-org-group-form" class="btn" data-variant="primary">${localizer.localize("admin.organizations.groups.action.link")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-close-dialog="link-org-group-dialog">
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>

    @for(OrganizationGroupView gv : linkedGroups)
        !{
            String groupId = gv.group().id().toString();
            Set<UUID> assignedRoleIds = gv.orgRoles().stream().map(OrganizationRole::id).collect(Collectors.toSet());
        }
        <dialog id="edit-group-roles-dialog-${groupId}"
                class="dialog"
                aria-labelledby="edit-group-roles-title-${groupId}">
            <div class="sm:max-w-md">
                <header>
                    <h2 id="edit-group-roles-title-${groupId}">${localizer.localize("admin.organizations.groups.modal.editRolesTitle", gv.group().name())}</h2>
                    <p>${localizer.localize("admin.organizations.groups.modal.editRolesDescription")}</p>
                </header>
                <section class="overflow-y-auto">
                    <form id="edit-group-roles-form-${groupId}" method="post" action="${baseUrl}/groups/${groupId}/roles" class="space-y-3">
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
                                               checked="${assignedRoleIds.contains(role.id())}">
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
                    <button type="button" class="btn" data-variant="outline" data-close-dialog="edit-group-roles-dialog-${groupId}">${localizer.localize("common.cancel")}</button>
                    <button type="submit" form="edit-group-roles-form-${groupId}" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
                </footer>
                <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-close-dialog="edit-group-roles-dialog-${groupId}">
                    @template.tag.icon(name = "close")
                </button>
            </div>
        </dialog>
    @endfor
</div>
