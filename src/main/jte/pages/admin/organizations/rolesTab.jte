@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.organization.application.OrganizationRoleSummary
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.organization.domain.OrganizationRole
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param List<OrganizationRoleSummary> roleSummaries = List.of()

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId();
}

<div class="space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div class="space-y-0.5">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.roles.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.roles.description")}</p>
        </div>
        <button type="button"
                class="btn shrink-0 self-start sm:self-auto"
                data-variant="primary"
                data-open-dialog="create-org-role-dialog">
            @template.tag.icon(name = "plus", dataIcon = "inline-start")
            <span>${localizer.localize("admin.organizations.roles.action.create")}</span>
        </button>
    </div>

    @if(roleSummaries.isEmpty())
        @template.components.empty_state(
            iconName = "tag",
            title = localizer.text("admin.organizations.roles.empty.title"),
            description = localizer.text("admin.organizations.roles.empty.description"),
            action = @`
                <button type="button" class="btn" data-variant="outline" data-open-dialog="create-org-role-dialog">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.organizations.roles.action.create")}</span>
                </button>
            `
        )
    @else
        <div class="rounded-xl border bg-card overflow-hidden">
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.organizations.roles.table.name")}</th>
                            <th scope="col" class="text-left hidden md:table-cell">${localizer.localize("admin.organizations.roles.table.description")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.organizations.table.members")}</th>
                            <th scope="col" class="text-right">${localizer.localize("admin.organizations.table.groups")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(OrganizationRoleSummary summary : roleSummaries)
                            !{OrganizationRole role = summary.role();}
                            !{String roleId = role.id().toString();}
                            <tr>
                                <td class="text-left align-middle font-mono text-xs font-medium text-foreground">${role.name()}</td>
                                <td class="text-left align-middle text-sm text-muted-foreground max-w-[20rem] truncate hidden md:table-cell"
                                    title="${role.description() != null ? role.description() : ""}">
                                    ${role.description() != null && !role.description().isBlank() ? role.description() : "—"}
                                </td>
                                <td class="text-right align-middle text-sm text-foreground tabular-nums whitespace-nowrap">${summary.memberCount()}</td>
                                <td class="text-right align-middle text-sm text-foreground tabular-nums whitespace-nowrap">${summary.groupCount()}</td>
                                <td class="text-right align-middle whitespace-nowrap">
                                    <div class="inline-flex items-center justify-end gap-1.5">
                                        <button type="button"
                                                class="btn"
                                                data-variant="outline"
                                                data-size="sm"
                                                data-open-dialog="edit-org-role-dialog-${roleId}">
                                            ${localizer.localize("common.edit")}
                                        </button>
                                        <form method="post"
                                              action="${baseUrl}/roles/${roleId}/delete"
                                              data-confirm-title="${localizer.text("admin.organizations.roles.confirm.deleteTitle")}"
                                              data-confirm-message="${localizer.text("admin.organizations.roles.confirm.delete", role.name())}"
                                              data-confirm-label="${localizer.text("common.delete")}"
                                              class="inline">
                                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                            <button type="submit" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.delete")} ${role.name()}">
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

    <dialog id="create-org-role-dialog" class="dialog" aria-labelledby="create-org-role-title">
        <div class="sm:max-w-md">
            <header>
                <h2 id="create-org-role-title">${localizer.localize("admin.organizations.roles.modal.createTitle")}</h2>
                <p>${localizer.localize("admin.organizations.roles.modal.createDescription")}</p>
            </header>
            <section class="overflow-y-auto">
                <form id="create-org-role-form" method="post" action="${baseUrl}/roles" class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <div class="space-y-2">
                        <label for="org-role-name" class="label">${localizer.localize("admin.organizations.roles.field.name")}</label>
                        <input id="org-role-name"
                               name="name"
                               type="text"
                               class="input w-full font-mono text-xs"
                               placeholder="${localizer.text("admin.organizations.roles.field.namePlaceholder")}"
                               maxlength="${OrganizationRole.MAX_NAME_LENGTH}"
                               required
                               autocomplete="off">
                    </div>
                    <div class="space-y-2">
                        <label for="org-role-description" class="label">${localizer.localize("admin.organizations.roles.field.description")}</label>
                        <input id="org-role-description"
                               name="description"
                               type="text"
                               class="input w-full"
                               placeholder="${localizer.text("admin.organizations.roles.field.descriptionPlaceholder")}"
                               maxlength="${OrganizationRole.MAX_DESCRIPTION_LENGTH}"
                               autocomplete="off">
                    </div>
                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-close-dialog="create-org-role-dialog">${localizer.localize("common.cancel")}</button>
                <button type="submit" form="create-org-role-form" class="btn" data-variant="primary">${localizer.localize("common.create")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-close-dialog="create-org-role-dialog">
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>

    @for(OrganizationRoleSummary summary : roleSummaries)
        !{OrganizationRole role = summary.role();}
        !{String roleId = role.id().toString();}
        <dialog id="edit-org-role-dialog-${roleId}" class="dialog" aria-labelledby="edit-org-role-title-${roleId}">
            <div class="sm:max-w-md">
                <header>
                    <h2 id="edit-org-role-title-${roleId}">${localizer.localize("admin.organizations.roles.modal.editTitle")}</h2>
                </header>
                <section class="overflow-y-auto">
                    <form id="edit-org-role-form-${roleId}" method="post" action="${baseUrl}/roles/${roleId}" class="space-y-4">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <div class="space-y-2">
                            <label for="org-role-edit-name-${roleId}" class="label">${localizer.localize("admin.organizations.roles.field.name")}</label>
                            <input id="org-role-edit-name-${roleId}"
                                   name="name"
                                   type="text"
                                   value="${role.name()}"
                                   class="input w-full font-mono text-xs"
                                   maxlength="${OrganizationRole.MAX_NAME_LENGTH}"
                                   required
                                   autocomplete="off">
                        </div>
                        <div class="space-y-2">
                            <label for="org-role-edit-desc-${roleId}" class="label">${localizer.localize("admin.organizations.roles.field.description")}</label>
                            <input id="org-role-edit-desc-${roleId}"
                                   name="description"
                                   type="text"
                                   value="${role.description() != null ? role.description() : ""}"
                                   class="input w-full"
                                   maxlength="${OrganizationRole.MAX_DESCRIPTION_LENGTH}"
                                   autocomplete="off">
                        </div>
                    </form>
                </section>
                <footer>
                    <button type="button" class="btn" data-variant="outline" data-close-dialog="edit-org-role-dialog-${roleId}">${localizer.localize("common.cancel")}</button>
                    <button type="submit" form="edit-org-role-form-${roleId}" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
                </footer>
                <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-close-dialog="edit-org-role-dialog-${roleId}">
                    @template.tag.icon(name = "close")
                </button>
            </div>
        </dialog>
    @endfor
</div>
