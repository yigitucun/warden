@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.permission.application.PermissionSummary
@import com.yigitucun.warden.permission.application.PermissionSummaryPage
@import com.yigitucun.warden.permission.domain.Permission
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param PermissionSummaryPage permissionPage
@param String searchQuery = ""
@param String formName = ""
@param String formDescription = ""
@param boolean openCreateModal = false
@param String statusMessage = null
@param String errorMessage = null

!{String baseUrl = "/admin/realms/" + realm.name() + "/permissions";}
!{String encodedQuery = searchQuery.isEmpty() ? "" : URLEncoder.encode(searchQuery, StandardCharsets.UTF_8);}

<div id="permissions-section" class="space-y-4">
    @if(errorMessage != null && !openCreateModal)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${errorMessage}</section>
        </div>
    @endif

    @if(permissionPage.items().isEmpty() && searchQuery.isEmpty())
        @template.components.empty_state(
            iconName = "key-round",
            title = localizer.text("admin.permissions.empty.title"),
            description = localizer.text("admin.permissions.empty.description"),
            action = layout.canEditActiveRealm() ? @`
                <button type="button" class="btn" data-variant="outline" data-dialog-open="create-permission-dialog">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.permissions.action.create")}</span>
                </button>
            ` : null
        )
    @else
        <form method="get"
              action="${baseUrl}"
              hx-indicator="#permissions-search-spinner, #permissions-list-content"
              class="warden-table-toolbar">
            <input type="hidden" name="size" value="${permissionPage.pageSize()}">
            <label for="permissions-search" class="sr-only">${localizer.localize("admin.permissions.filter.placeholder")}</label>
            <div class="input-group w-full sm:max-w-sm">
                <input id="permissions-search"
                       type="search"
                       name="q"
                       value="${searchQuery}"
                       placeholder="${localizer.text("admin.permissions.filter.placeholder")}">
                <span id="permissions-search-spinner"
                      data-align="inline-end"
                      class="warden-search-spinner text-muted-foreground"
                      aria-hidden="true">
                    @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                </span>
            </div>
            <div class="flex items-center gap-2">
                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.permissions.filter.apply")}</button>
                @if(!searchQuery.isEmpty())
                    <a href="${baseUrl}?size=${permissionPage.pageSize()}" class="btn" data-variant="ghost">
                        ${localizer.localize("admin.permissions.filter.clear")}
                    </a>
                @endif
            </div>
        </form>

        <div id="permissions-list-content" class="warden-search-target">
            @if(permissionPage.items().isEmpty())
                @template.components.empty_state(
                    iconName = "key-round",
                    title = localizer.text("admin.permissions.emptySearch.title"),
                    description = localizer.text("admin.permissions.emptySearch.description", searchQuery)
                )
            @else
                <div class="warden-table-card">
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.permissions.table.permission")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.permissions.table.description")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.permissions.table.roles")}</th>
                                    <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.permissions.table.createdAt")}</th>
                                    @if(layout.canEditActiveRealm())
                                        <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                                    @endif
                                </tr>
                            </thead>
                            <tbody>
                                @for(PermissionSummary summary : permissionPage.items())
                                    !{Permission permission = summary.permission();}
                                    !{String permId = permission.id().toString();}
                                    !{String permUrl = baseUrl + "/" + permId;}
                                    !{String editDialogId = "edit-permission-dialog-" + permId;}
                                    !{String editFormId = "edit-permission-form-" + permId;}
                                    !{String editSubmitId = "edit-permission-submit-" + permId;}
                                    <tr id="permission-row-${permId}">
                                        <td class="text-left whitespace-nowrap">
                                            <span class="font-mono text-xs font-medium text-foreground">${permission.name()}</span>
                                        </td>
                                        <td class="text-left text-sm text-muted-foreground max-w-[20rem] truncate"
                                            title="${permission.description() != null ? permission.description() : ""}">
                                            ${permission.description() != null ? permission.description() : "—"}
                                        </td>
                                        <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap">
                                            ${summary.roleCount()}
                                        </td>
                                        <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap hidden lg:table-cell">
                                            ${AdminLayoutModel.formatTimestamp(permission.createdAt())}
                                        </td>
                                        @if(layout.canEditActiveRealm())
                                            <td class="text-right whitespace-nowrap">
                                                <div id="permission-actions-${permId}" class="dropdown-menu">
                                                    <button type="button"
                                                            id="permission-actions-${permId}-trigger"
                                                            class="btn"
                                                            data-variant="ghost"
                                                            data-size="icon-sm"
                                                            aria-haspopup="menu"
                                                            aria-controls="permission-actions-${permId}-menu"
                                                            aria-expanded="false"
                                                            aria-label="${localizer.text("common.actions")}">
                                                        @template.tag.icon(name = "more-horizontal")
                                                    </button>
                                                    <div id="permission-actions-${permId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[10rem]">
                                                        <div role="menu" id="permission-actions-${permId}-menu" aria-labelledby="permission-actions-${permId}-trigger">
                                                            <button type="button"
                                                                    role="menuitem"
                                                                    data-dialog-open="${editDialogId}"
                                                                    class="w-full text-left">
                                                                <span>${localizer.localize("admin.permissions.action.edit")}</span>
                                                            </button>
                                                            <form method="post"
                                                                  action="${permUrl}/delete"
                                                                  hx-delete="${permUrl}"
                                                                  hx-target="#permissions-section"
                                                                  hx-swap="outerHTML"
                                                                  hx-disinherit="hx-target hx-swap"
                                                                  hx-confirm="${localizer.text("admin.permissions.delete.confirm", permission.name())}"
                                                                  class="w-full">
                                                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                                <input type="hidden" name="q" value="${searchQuery}">
                                                                <input type="hidden" name="page" value="${permissionPage.page()}">
                                                                <input type="hidden" name="size" value="${permissionPage.pageSize()}">
                                                                <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                                                                    <span>${localizer.localize("common.delete")}</span>
                                                                </button>
                                                            </form>
                                                        </div>
                                                    </div>
                                                </div>
                                            </td>
                                        @endif
                                    </tr>
                                @endfor
                            </tbody>
                        </table>
                    </div>

                    <div class="warden-table-footer">
                        <p class="text-xs text-muted-foreground tabular-nums">
                            ${localizer.localize("admin.permissions.pagination.summary", permissionPage.page() + 1, Math.max(permissionPage.totalPages(), 1), permissionPage.totalItems())}
                        </p>
                        <div class="flex items-center gap-2">
                            @if(permissionPage.hasPrevious())
                                <a href="${baseUrl}?page=${permissionPage.page() - 1}&size=${permissionPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + encodedQuery}"
                                   class="btn"
                                   data-variant="outline">
                                    ${localizer.localize("common.previous")}
                                </a>
                            @else
                                <button type="button" class="btn" data-variant="outline" disabled>
                                    ${localizer.localize("common.previous")}
                                </button>
                            @endif
                            @if(permissionPage.hasNext())
                                <a href="${baseUrl}?page=${permissionPage.page() + 1}&size=${permissionPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + encodedQuery}"
                                   class="btn"
                                   data-variant="outline">
                                    ${localizer.localize("common.next")}
                                </a>
                            @else
                                <button type="button" class="btn" data-variant="outline" disabled>
                                    ${localizer.localize("common.next")}
                                </button>
                            @endif
                        </div>
                    </div>
                </div>

                @for(PermissionSummary summary : permissionPage.items())
                    !{Permission permission = summary.permission();}
                    !{String permId = permission.id().toString();}
                    !{String permUrl = baseUrl + "/" + permId;}
                    !{String editDialogId = "edit-permission-dialog-" + permId;}
                    !{String editFormId = "edit-permission-form-" + permId;}
                    !{String editSubmitId = "edit-permission-submit-" + permId;}
                    <dialog id="${editDialogId}"
                            class="dialog"
                            aria-labelledby="${editDialogId}-title"
                            aria-describedby="${editDialogId}-desc"
                            data-reset-on-close="true">
                        <div class="sm:max-w-md">
                            <header>
                                <h2 id="${editDialogId}-title">${localizer.localize("admin.permissions.editModal.title")}</h2>
                                <p id="${editDialogId}-desc" class="font-mono text-xs">${permission.name()}</p>
                            </header>
                            <section>
                                <form id="${editFormId}"
                                      method="post"
                                      action="${permUrl}"
                                      hx-post="${permUrl}"
                                      hx-target="#permissions-section"
                                      hx-swap="outerHTML"
                                      hx-disinherit="hx-target hx-swap"
                                      hx-disabled-elt="#${editSubmitId}"
                                      class="space-y-4">
                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                    <input type="hidden" name="q" value="${searchQuery}">
                                    <input type="hidden" name="page" value="${permissionPage.page()}">
                                    <input type="hidden" name="size" value="${permissionPage.pageSize()}">

                                    <div class="field gap-2">
                                        <label for="edit-perm-desc-${permId}" class="label">${localizer.localize("admin.permissions.field.description")}</label>
                                        <textarea id="edit-perm-desc-${permId}"
                                                  name="description"
                                                  rows="3"
                                                  maxlength="500"
                                                  placeholder="${localizer.text("admin.permissions.field.descriptionPlaceholder")}"
                                                  class="textarea w-full">${permission.description() != null ? permission.description() : ""}</textarea>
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
        </div>
    @endif

    <dialog id="create-permission-dialog"
            class="dialog"
            aria-labelledby="create-permission-dialog-title"
            aria-describedby="create-permission-dialog-desc"
            data-auto-open-dialog="${openCreateModal ? "true" : null}"
            data-reset-on-close="true">
        <div class="sm:max-w-md">
            <header>
                <h2 id="create-permission-dialog-title">${localizer.localize("admin.permissions.createModal.title")}</h2>
                <p id="create-permission-dialog-desc">${localizer.localize("admin.permissions.createModal.description")}</p>
            </header>
            <section>
                <form id="create-permission-form"
                      method="post"
                      action="${baseUrl}"
                      hx-post="${baseUrl}"
                      hx-target="#permissions-section"
                      hx-swap="outerHTML"
                      hx-disinherit="hx-target hx-swap"
                      hx-disabled-elt="#create-permission-submit-btn"
                      class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <input type="hidden" name="q" value="${searchQuery}">
                    <input type="hidden" name="page" value="${permissionPage.page()}">
                    <input type="hidden" name="size" value="${permissionPage.pageSize()}">

                    @if(errorMessage != null && openCreateModal)
                        <div role="alert" class="alert" data-variant="destructive" data-dialog-error="true">
                            @template.tag.icon(name = "alert-circle")
                            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                            <section>${errorMessage}</section>
                        </div>
                    @endif

                    <div class="field gap-2">
                        <label for="permission-create-name" class="label">${localizer.localize("admin.permissions.field.name")}</label>
                        <input id="permission-create-name"
                               name="name"
                               type="text"
                               maxlength="128"
                               required
                               value="${formName}"
                               placeholder="${localizer.text("admin.permissions.field.namePlaceholder")}"
                               autocomplete="off"
                               class="input w-full font-mono text-xs">
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.permissions.field.nameHelp")}</p>
                    </div>

                    <div class="field gap-2">
                        <label for="permission-create-description" class="label">${localizer.localize("admin.permissions.field.description")}</label>
                        <textarea id="permission-create-description"
                                  name="description"
                                  rows="3"
                                  maxlength="500"
                                  placeholder="${localizer.text("admin.permissions.field.descriptionPlaceholder")}"
                                  class="textarea w-full">${formDescription}</textarea>
                    </div>
                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                <button id="create-permission-submit-btn" type="submit" form="create-permission-form" class="btn" data-variant="primary">${localizer.localize("admin.permissions.action.create")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-dialog-close>
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>
</div>
