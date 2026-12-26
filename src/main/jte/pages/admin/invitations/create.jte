@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.admin.web.AdminUserInvitationController.InviteRowInput
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<OAuth2Client> clients = List.of()
@param List<Role> roles = List.of()
@param String selectedClientId = ""
@param List<InviteRowInput> rows = List.of()
@param int maxRows = 5
@param boolean emailProviderEnabled = false
@param boolean templateEnabled = true
@param String errorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.invitations.create.title"),
    content = @`
        <div class="max-w-2xl mx-auto space-y-6">
            <div class="space-y-2">
                <a href="/admin/realms/${realm.name()}/invitations" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.invitations.action.backToList")}</span>
                </a>
                <div class="space-y-1">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.invitations.create.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.invitations.create.description", realm.name(), maxRows)}</p>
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
                        <a href="/admin/realms/${realm.name()}/email/templates/user-invitation" class="ms-1.5 font-medium underline underline-offset-4">
                            ${localizer.localize("admin.invitations.warning.configureTemplate")}
                        </a>
                    </section>
                </div>
            @endif

            @if(errorMessage != null && !errorMessage.isBlank())
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            <div class="card">
                <form method="post" action="/admin/realms/${realm.name()}/invitations" class="space-y-6">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                    <div class="p-5 sm:p-6 space-y-6">
                        <div class="field">
                            <label for="invitation-client" class="label">${localizer.localize("admin.invitations.field.application")}</label>
                            <select id="invitation-client" name="clientId" class="select w-full">
                                <option value="">${localizer.localize("admin.invitations.field.applicationNone")}</option>
                                @for(OAuth2Client client : clients)
                                    <option value="${client.clientId()}" selected="${client.clientId().equals(selectedClientId)}">
                                        ${client.clientName() != null && !client.clientName().isBlank() ? client.clientName() + " (" + client.clientId() + ")" : client.clientId()}
                                    </option>
                                @endfor
                            </select>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.invitations.field.applicationHelp")}</p>
                        </div>

                        <div class="space-y-3">
                            <div class="flex items-center justify-between gap-2">
                                <div>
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
                                    !{InviteRowInput row = rows.get(i);}
                                    <div class="grid gap-3 sm:grid-cols-[minmax(0,1fr)_14rem_auto] sm:items-end" data-invite-row>
                                        <div class="field">
                                            <label class="label" for="invitation-email-${i}">${localizer.localize("admin.invitations.field.email")}</label>
                                            <input id="invitation-email-${i}"
                                                   type="email"
                                                   name="emails"
                                                   value="${row.email()}"
                                                   class="input w-full"
                                                   placeholder="${localizer.text("admin.invitations.field.emailPlaceholder")}"
                                                   maxlength="254"
                                                   required
                                                   autocomplete="email">
                                        </div>
                                        <div class="field">
                                            <label class="label" for="invitation-role-${i}">${localizer.localize("admin.invitations.field.role")}</label>
                                            <select id="invitation-role-${i}" name="roleIds" class="select w-full">
                                                <option value="">${localizer.localize("admin.invitations.field.roleNone")}</option>
                                                @for(Role role : roles)
                                                    <option value="${role.id().toString()}" selected="${role.id().toString().equals(row.roleId())}">
                                                        ${role.name()}
                                                    </option>
                                                @endfor
                                            </select>
                                        </div>
                                        <div class="flex sm:justify-end">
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
                    </div>

                    <footer class="border-t px-5 py-4 sm:px-6 flex items-center justify-end gap-2">
                        <a href="/admin/realms/${realm.name()}/invitations" class="btn" data-variant="outline">
                            ${localizer.localize("common.cancel")}
                        </a>
                        <button type="submit" class="btn" data-variant="primary" disabled="${!emailProviderEnabled || !templateEnabled}">
                            @template.tag.icon(name = "send", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.invitations.action.send")}</span>
                        </button>
                    </footer>
                </form>
            </div>
        </div>
    `
)
