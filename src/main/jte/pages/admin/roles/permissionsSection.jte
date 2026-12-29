@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.permission.domain.Permission
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Role role
@param List<Permission> assignedPermissions = List.of()
@param String permissionsErrorMessage = null
@param String permissionsStatusMessage = null

!{String roleBaseUrl = "/admin/realms/" + realm.name() + "/roles/" + role.id().toString();}
!{String dialogId = "role-permissions-assign-dialog";}

<section id="role-permissions-section" class="space-y-4">
    <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div class="space-y-1">
            <div class="flex items-center gap-2">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.roles.detail.permissions.title")}</h2>
                @if(!assignedPermissions.isEmpty())
                    <span class="badge tabular-nums" data-variant="secondary">${assignedPermissions.size()}</span>
                @endif
            </div>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.roles.detail.permissions.description")}</p>
        </div>
        <button type="button"
                class="btn shrink-0 self-start"
                data-variant="primary"
                data-dialog-open="${dialogId}">
            @template.tag.icon(name = "plus", dataIcon = "inline-start")
            <span>${localizer.localize("admin.roles.detail.permissions.assignAction")}</span>
        </button>
    </div>

    @if(permissionsErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${permissionsErrorMessage}</section>
        </div>
    @endif

    <div id="role-permissions-list" class="rounded-xl border bg-card overflow-hidden">
        @if(assignedPermissions.isEmpty())
            <div class="py-8 px-6">
                @template.components.empty_state(
                    iconName = "key-round",
                    title = localizer.text("admin.roles.detail.permissions.emptyTitle"),
                    description = localizer.text("admin.roles.detail.permissions.empty"),
                    bordered = false
                )
            </div>
        @else
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.permissions.table.permission")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.permissions.table.description")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(Permission permission : assignedPermissions)
                            <tr>
                                <td class="text-left whitespace-nowrap">
                                    <span class="font-mono text-xs font-medium text-foreground">${permission.name()}</span>
                                </td>
                                <td class="text-left text-sm text-muted-foreground max-w-[24rem] truncate"
                                    title="${permission.description() != null ? permission.description() : ""}">
                                    ${permission.description() != null && !permission.description().isBlank() ? permission.description() : "—"}
                                </td>
                                <td class="text-right whitespace-nowrap">
                                    <form method="post"
                                          action="${roleBaseUrl}/permissions/${permission.id().toString()}/delete"
                                          hx-delete="${roleBaseUrl}/permissions/${permission.id().toString()}"
                                          hx-target="#role-permissions-section"
                                          hx-swap="outerHTML"
                                          hx-disinherit="hx-target hx-swap"
                                          class="inline-block">
                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                        <button type="submit"
                                                class="btn text-muted-foreground hover:text-destructive"
                                                data-variant="ghost"
                                                data-size="xs">
                                            ${localizer.localize("admin.roles.detail.permissions.removeAction")}
                                        </button>
                                    </form>
                                </td>
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>
        @endif
    </div>

    <dialog id="${dialogId}"
            class="dialog"
            aria-labelledby="${dialogId}-title"
            aria-describedby="${dialogId}-description"
            data-multiselect-modal
            data-multiselect-param="permissionIds">
        <div class="sm:max-w-lg">
            <header>
                <h2 id="${dialogId}-title">${localizer.localize("admin.roles.detail.permissions.modalTitle")}</h2>
                <p id="${dialogId}-description">${localizer.localize("admin.roles.detail.permissions.modalDescription")}</p>
            </header>
            <section class="space-y-3 min-w-0">
                <div>
                    <label for="role-permission-candidate-search" class="sr-only">${localizer.localize("admin.roles.detail.permissions.candidatePlaceholder")}</label>
                    <div class="input-group">
                        <span data-align="inline-start" aria-hidden="true">
                            @template.tag.icon(name = "search", className = "size-4 shrink-0")
                        </span>
                        <input id="role-permission-candidate-search"
                               type="search"
                               name="q"
                               autocomplete="off"
                               data-multiselect-search
                               placeholder="${localizer.text("admin.roles.detail.permissions.candidatePlaceholder")}"
                               hx-get="${roleBaseUrl}/permissions/candidates"
                               hx-trigger="input changed delay:250ms, search, warden:load"
                               hx-target="#role-permission-candidates"
                               hx-indicator="#role-permission-candidate-spinner, #role-permission-candidates"
                               hx-swap="innerHTML"
                               hx-disinherit="hx-target hx-swap">
                        <span id="role-permission-candidate-spinner"
                              data-align="inline-end"
                              class="warden-search-spinner text-muted-foreground"
                              aria-hidden="true">
                            @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                        </span>
                    </div>
                </div>
                <div id="role-permission-candidates"
                     class="max-h-72 sm:max-h-80 overflow-y-auto empty:hidden warden-search-target"
                     aria-live="polite"></div>
                <form id="${dialogId}-form"
                      method="post"
                      action="${roleBaseUrl}/permissions"
                      hx-post="${roleBaseUrl}/permissions"
                      hx-target="#role-permissions-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      hx-disabled-elt="#${dialogId}-submit"
                      class="hidden">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <div data-multiselect-inputs class="hidden"></div>
                </form>
            </section>
            <footer class="sm:justify-between items-center">
                <div class="flex items-center gap-2 min-w-0">
                    <span data-multiselect-count
                          data-empty-label="${localizer.text("admin.multiselect.noneSelected")}"
                          data-label-template="${localizer.text("admin.multiselect.selectedCount")}"
                          class="text-xs text-muted-foreground tabular-nums">
                        ${localizer.localize("admin.multiselect.noneSelected")}
                    </span>
                    <button type="button"
                            data-multiselect-clear
                            class="btn hidden"
                            data-variant="ghost"
                            data-size="xs">
                        ${localizer.localize("admin.multiselect.clear")}
                    </button>
                </div>
                <div class="flex items-center gap-2 shrink-0">
                    <button type="button" class="btn" data-variant="outline" data-dialog-close>
                        ${localizer.localize("common.cancel")}
                    </button>
                    <button id="${dialogId}-submit"
                            type="submit"
                            form="${dialogId}-form"
                            class="btn"
                            data-variant="primary"
                            data-multiselect-submit
                            data-label-empty="${localizer.text("admin.multiselect.assign")}"
                            data-label-count="${localizer.text("admin.multiselect.assignCount")}"
                            disabled>
                        ${localizer.localize("admin.multiselect.assign")}
                    </button>
                </div>
            </footer>
            <button type="button"
                    class="btn"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-label="${localizer.text("common.close")}"
                    data-dialog-close>
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>
</section>
