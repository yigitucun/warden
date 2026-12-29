@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.delegatedadmin.application.DelegatedRealmAdminView
@import com.yigitucun.warden.delegatedadmin.domain.DelegatedAdminAccessLevel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<DelegatedRealmAdminView> delegatedAdmins
@param List<User> candidates = List.of()
@param String formUserId = ""
@param String formAccessLevel = "REALM_ADMIN"
@param boolean openAssignModal = false
@param String statusMessage = null
@param String errorMessage = null

!{String baseUrl = "/admin/realms/" + realm.name() + "/delegated-admins";}

<div id="delegated-admins-section" class="space-y-4">
    @if(errorMessage != null && !openAssignModal)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${errorMessage}</section>
        </div>
    @endif

    @if(statusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${statusMessage}</h2>
        </div>
    @endif

    @if(delegatedAdmins.isEmpty())
        @template.components.empty_state(
            iconName = "user-check",
            title = localizer.text("admin.delegatedAdmins.empty.title"),
            description = localizer.text("admin.delegatedAdmins.empty.description"),
            action = !candidates.isEmpty() ? @`
                <button type="button" class="btn" data-variant="outline" data-dialog-open="assign-delegated-admin-dialog">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.delegatedAdmins.action.assign")}</span>
                </button>
            ` : null
        )
    @else
        <div class="warden-table-card">
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.delegatedAdmins.table.user")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.delegatedAdmins.table.accessLevel")}</th>
                            <th scope="col" class="text-left hidden md:table-cell">${localizer.localize("admin.delegatedAdmins.table.grantedBy")}</th>
                            <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.delegatedAdmins.table.grantedAt")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(DelegatedRealmAdminView entry : delegatedAdmins)
                            !{String userId = entry.userId().toString();}
                            !{String entryUrl = baseUrl + "/" + userId;}
                            !{String editDialogId = "edit-delegated-admin-dialog-" + userId;}
                            !{String badgeVariant = entry.accessLevel() == DelegatedAdminAccessLevel.REALM_ADMIN ? "secondary" : "outline";}
                            <tr id="delegated-admin-row-${userId}">
                                <td class="text-left">
                                    <div class="flex flex-col gap-0.5 min-w-0">
                                        <span class="font-medium text-foreground truncate">${entry.username()}</span>
                                        @if(entry.email() != null && !entry.email().isBlank())
                                            <span class="text-xs text-muted-foreground font-mono truncate">${entry.email()}</span>
                                        @endif
                                    </div>
                                </td>
                                <td class="text-left whitespace-nowrap">
                                    <span class="badge font-mono" data-variant="${badgeVariant}">
                                        ${entry.accessLevel().name()}
                                    </span>
                                </td>
                                <td class="text-left text-sm text-muted-foreground hidden md:table-cell">
                                    ${entry.grantedByUsername() != null ? entry.grantedByUsername() : "—"}
                                </td>
                                <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">
                                    ${AdminLayoutModel.formatTimestamp(entry.createdAt())}
                                </td>
                                <td class="text-right whitespace-nowrap">
                                    <div id="delegated-admin-actions-${userId}" class="dropdown-menu">
                                        <button type="button"
                                                id="delegated-admin-actions-${userId}-trigger"
                                                class="btn"
                                                data-variant="ghost"
                                                data-size="icon-sm"
                                                aria-haspopup="menu"
                                                aria-controls="delegated-admin-actions-${userId}-menu"
                                                aria-expanded="false"
                                                aria-label="${localizer.text("common.actions")}">
                                            @template.tag.icon(name = "more-horizontal")
                                        </button>
                                        <div id="delegated-admin-actions-${userId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[11rem]">
                                            <div role="menu" id="delegated-admin-actions-${userId}-menu" aria-labelledby="delegated-admin-actions-${userId}-trigger">
                                                <button type="button"
                                                        role="menuitem"
                                                        data-dialog-open="${editDialogId}"
                                                        class="w-full text-left">
                                                    <span>${localizer.localize("admin.delegatedAdmins.action.editLevel")}</span>
                                                </button>
                                                <hr role="separator" />
                                                <form method="post"
                                                      action="${entryUrl}/delete"
                                                      hx-delete="${entryUrl}"
                                                      hx-target="#delegated-admins-section"
                                                      hx-swap="outerHTML"
                                                      hx-disinherit="hx-target hx-swap"
                                                      hx-confirm="${localizer.text("admin.delegatedAdmins.revoke.confirm", entry.username(), realm.name())}"
                                                      class="w-full">
                                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                    <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                                                        <span>${localizer.localize("admin.delegatedAdmins.action.revoke")}</span>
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
        </div>

        @for(DelegatedRealmAdminView entry : delegatedAdmins)
            !{String userId = entry.userId().toString();}
            !{String entryUrl = baseUrl + "/" + userId;}
            !{String editDialogId = "edit-delegated-admin-dialog-" + userId;}
            !{String editFormId = "edit-delegated-admin-form-" + userId;}
            !{String editSubmitId = "edit-delegated-admin-submit-" + userId;}
            <dialog id="${editDialogId}"
                    class="dialog"
                    aria-labelledby="${editDialogId}-title"
                    aria-describedby="${editDialogId}-desc"
                    data-reset-on-close="true">
                <div class="sm:max-w-md">
                    <header>
                        <h2 id="${editDialogId}-title">${localizer.localize("admin.delegatedAdmins.editModal.title")}</h2>
                        <p id="${editDialogId}-desc" class="font-mono text-xs">${entry.username()}</p>
                    </header>
                    <section>
                        <form id="${editFormId}"
                              method="post"
                              action="${entryUrl}"
                              hx-post="${entryUrl}"
                              hx-target="#delegated-admins-section"
                              hx-swap="outerHTML"
                              hx-disinherit="hx-target hx-swap"
                              hx-disabled-elt="#${editSubmitId}"
                              class="space-y-4">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <div class="field gap-2">
                                <label for="edit-delegated-level-${userId}" class="label">${localizer.localize("admin.delegatedAdmins.field.accessLevel")}</label>
                                <select id="edit-delegated-level-${userId}" name="accessLevel" class="select w-full">
                                    <option value="REALM_ADMIN" selected="${entry.accessLevel() == DelegatedAdminAccessLevel.REALM_ADMIN}">
                                        ${localizer.localize("admin.delegatedAdmins.level.realmAdmin")}
                                    </option>
                                    <option value="REALM_VIEWER" selected="${entry.accessLevel() == DelegatedAdminAccessLevel.REALM_VIEWER}">
                                        ${localizer.localize("admin.delegatedAdmins.level.realmViewer")}
                                    </option>
                                </select>
                            </div>
                        </form>
                    </section>
                    <footer>
                        <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                        <button id="${editSubmitId}" type="submit" form="${editFormId}" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
                    </footer>
                    <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-dialog-close>
                        @template.tag.icon(name = "close")
                    </button>
                </div>
            </dialog>
        @endfor
    @endif

    <dialog id="assign-delegated-admin-dialog"
            class="dialog"
            aria-labelledby="assign-delegated-admin-dialog-title"
            aria-describedby="assign-delegated-admin-dialog-desc"
            data-auto-open-dialog="${openAssignModal ? "true" : null}"
            data-reset-on-close="true">
        <div class="sm:max-w-md">
            <header>
                <h2 id="assign-delegated-admin-dialog-title">${localizer.localize("admin.delegatedAdmins.assignModal.title")}</h2>
                <p id="assign-delegated-admin-dialog-desc">${localizer.localize("admin.delegatedAdmins.assignModal.description", realm.name())}</p>
            </header>
            <section>
                <form id="assign-delegated-admin-form"
                      method="post"
                      action="${baseUrl}"
                      hx-post="${baseUrl}"
                      hx-target="#delegated-admins-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      hx-disabled-elt="#assign-delegated-admin-submit-btn"
                      class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                    @if(errorMessage != null && openAssignModal)
                        <div role="alert" class="alert" data-variant="destructive" data-dialog-error="true">
                            @template.tag.icon(name = "alert-circle")
                            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                            <section>${errorMessage}</section>
                        </div>
                    @endif

                    <div class="field gap-2">
                        <label for="delegated-admin-user-id" class="label">${localizer.localize("admin.delegatedAdmins.field.user")}</label>
                        <select id="delegated-admin-user-id" name="userId" class="select w-full" required>
                            <option value="">${localizer.localize("admin.delegatedAdmins.field.userPlaceholder")}</option>
                            @for(User candidate : candidates)
                                <option value="${candidate.id().toString()}" selected="${candidate.id().toString().equals(formUserId)}">
                                    ${candidate.username()}@if(candidate.email() != null && !candidate.email().isBlank()) (${candidate.email()})@endif
                                </option>
                            @endfor
                        </select>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.delegatedAdmins.field.userHelp")}</p>
                    </div>

                    <div class="field gap-2">
                        <label for="delegated-admin-access-level" class="label">${localizer.localize("admin.delegatedAdmins.field.accessLevel")}</label>
                        <select id="delegated-admin-access-level" name="accessLevel" class="select w-full" required>
                            <option value="REALM_ADMIN" selected="${"REALM_ADMIN".equals(formAccessLevel)}">
                                ${localizer.localize("admin.delegatedAdmins.level.realmAdmin")}
                            </option>
                            <option value="REALM_VIEWER" selected="${"REALM_VIEWER".equals(formAccessLevel)}">
                                ${localizer.localize("admin.delegatedAdmins.level.realmViewer")}
                            </option>
                        </select>
                    </div>
                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                <button id="assign-delegated-admin-submit-btn" type="submit" form="assign-delegated-admin-form" class="btn" data-variant="primary">${localizer.localize("admin.delegatedAdmins.action.assign")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-dialog-close>
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>
</div>
