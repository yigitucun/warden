@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.admin.web.AdminOrganizationController.OrgConnectionOption
@import com.yigitucun.warden.admin.web.AdminOrganizationController.OrgInviteRowInput
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.organization.domain.OrganizationRole
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param List<OAuth2Client> clients = List.of()
@param List<OrganizationRole> orgRoles = List.of()
@param List<OrgConnectionOption> connectionOptions = List.of()
@param String selectedClientId = ""
@param List<OrgInviteRowInput> rows = List.of()
@param int maxRows = 5
@param boolean emailProviderEnabled = false
@param boolean templateEnabled = true
@param String errorMessage = null

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId();
}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.organizations.invitations.create.title"),
    content = @`
        <div class="max-w-3xl mx-auto space-y-6">
            <div class="space-y-2">
                <a href="${baseUrl}?tab=invitations" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.organizations.invitations.action.backToTab")}</span>
                </a>
                <div class="space-y-1">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.organizations.invitations.create.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.invitations.create.description", organization.displayName(), maxRows)}</p>
                </div>
            </div>

            @if(!emailProviderEnabled)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-triangle")
                    <h2>${localizer.localize("admin.invitations.warning.emailDisabledTitle")}</h2>
                    <section>
                        <span>${localizer.localize("admin.invitations.warning.emailDisabledDescription")}</span>
                        <a href="/admin/realms/${realm.name()}/email" class="ms-1.5 font-medium underline underline-offset-4">
                            ${localizer.localize("admin.invitations.warning.configureEmail")}
                        </a>
                    </section>
                </div>
            @elseif(!templateEnabled)
                <div role="alert" class="alert">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("admin.invitations.warning.templateDisabledTitle")}</h2>
                    <section>
                        <span>${localizer.localize("admin.invitations.warning.templateDisabledDescription")}</span>
                        <a href="/admin/realms/${realm.name()}/email-templates/USER_INVITATION" class="ms-1.5 font-medium underline underline-offset-4">
                            ${localizer.localize("admin.invitations.warning.configureTemplate")}
                        </a>
                    </section>
                </div>
            @endif

            @if(clients.isEmpty())
                <div role="alert" class="alert">
                    @template.tag.icon(name = "alert-triangle")
                    <h2>${localizer.localize("admin.organizations.invitations.noAllowedApps.title")}</h2>
                    <section>
                        <span>${localizer.localize("admin.organizations.invitations.noAllowedApps.description")}</span>
                        <a href="${baseUrl}?tab=applications" class="ms-1.5 font-medium underline underline-offset-4">
                            ${localizer.localize("admin.organizations.invitations.noAllowedApps.action")}
                        </a>
                    </section>
                </div>
            @endif

            <div class="rounded-xl border bg-card p-5 sm:p-6">
                <form method="post" action="${baseUrl}/invitations" class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                    @if(errorMessage != null && !errorMessage.isBlank())
                        <div role="alert" class="alert" data-variant="destructive">
                            @template.tag.icon(name = "alert-circle")
                            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                            <section>${errorMessage}</section>
                        </div>
                    @endif

                    <div class="space-y-2">
                        <label for="org-invite-client" class="label">${localizer.localize("admin.organizations.invitations.field.application")}</label>
                        <select id="org-invite-client" name="clientId" class="select w-full" required>
                            <option value="">${localizer.localize("admin.organizations.invitations.field.applicationSelect")}</option>
                            @for(OAuth2Client client : clients)
                                <option value="${client.clientId()}" selected="${client.clientId().equals(selectedClientId)}">
                                    ${client.clientName() != null && !client.clientName().isBlank() ? client.clientName() + " (" + client.clientId() + ")" : client.clientId()}
                                </option>
                            @endfor
                        </select>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.invitations.field.applicationHelp")}</p>
                    </div>

                    <div class="border-t pt-4 space-y-4">
                        <div class="flex items-center justify-between gap-2">
                            <div class="space-y-0.5">
                                <h2 class="text-sm font-medium text-foreground">${localizer.localize("admin.invitations.field.recipients")}</h2>
                                <p class="text-xs text-muted-foreground">${localizer.localize("admin.invitations.field.recipientsHelp", maxRows)}</p>
                            </div>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="outline"
                                    data-size="sm"
                                    data-invite-add-row
                                    data-max-rows="${maxRows}">
                                @template.tag.icon(name = "plus", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                                <span>${localizer.localize("admin.invitations.action.addRow")}</span>
                            </button>
                        </div>

                        <div class="space-y-3" data-invite-rows data-max-rows="${maxRows}">
                            @for(int i = 0; i < rows.size(); i++)
                                !{OrgInviteRowInput row = rows.get(i);}
                                <div class="grid gap-3 md:grid-cols-2 lg:grid-cols-[minmax(0,1fr)_13.5rem_10.5rem_auto] lg:items-end" data-invite-row>
                                    <div class="space-y-1.5">
                                        <label class="label" for="org-invite-email-${i}">${localizer.localize("admin.invitations.field.email")}</label>
                                        <input id="org-invite-email-${i}"
                                               type="email"
                                               name="emails"
                                               value="${row.email()}"
                                               class="input w-full"
                                               placeholder="${localizer.text("admin.invitations.field.emailPlaceholder")}"
                                               maxlength="254"
                                               required
                                               autocomplete="email">
                                    </div>
                                    <div class="space-y-1.5">
                                        <label class="label" for="org-invite-connection-${i}">${localizer.localize("admin.organizations.invitations.field.connection")}</label>
                                        <select id="org-invite-connection-${i}" name="connectionKeys" class="select w-full">
                                            <option value="">${localizer.localize("admin.organizations.invitations.connection.any")}</option>
                                            @for(OrgConnectionOption option : connectionOptions)
                                                <option value="${option.key()}" selected="${option.key().equals(row.connectionKey())}">
                                                    ${option.label()}
                                                </option>
                                            @endfor
                                        </select>
                                    </div>
                                    <div class="space-y-1.5">
                                        <label class="label" for="org-invite-role-${i}">${localizer.localize("admin.organizations.invitations.field.orgRole")}</label>
                                        <select id="org-invite-role-${i}" name="orgRoleIds" class="select w-full">
                                            <option value="">${localizer.localize("admin.invitations.field.roleNone")}</option>
                                            @for(OrganizationRole role : orgRoles)
                                                <option value="${role.id().toString()}" selected="${role.id().toString().equals(row.orgRoleId())}">
                                                    ${role.name()}
                                                </option>
                                            @endfor
                                        </select>
                                    </div>
                                    <div class="flex md:justify-end">
                                        <button type="button"
                                                class="btn"
                                                data-variant="ghost"
                                                data-size="icon"
                                                data-invite-remove-row
                                                aria-label="${localizer.text("admin.invitations.action.removeRow")}"
                                                title="${localizer.text("admin.invitations.action.removeRow")}">
                                            @template.tag.icon(name = "trash", className = "size-4 shrink-0 text-muted-foreground")
                                        </button>
                                    </div>
                                </div>
                            @endfor
                        </div>
                    </div>

                    <div class="flex items-center justify-end gap-2 pt-2">
                        <a href="${baseUrl}?tab=invitations" class="btn" data-variant="outline">
                            ${localizer.localize("common.cancel")}
                        </a>
                        <button type="submit" class="btn" data-variant="primary" disabled="${!emailProviderEnabled || !templateEnabled || clients.isEmpty()}">
                            @template.tag.icon(name = "send", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.invitations.action.send")}</span>
                        </button>
                    </div>
                </form>
            </div>
        </div>
    `
)
