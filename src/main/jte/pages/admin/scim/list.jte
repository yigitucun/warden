@import java.time.Instant
@import java.util.List
@import java.util.Map
@import java.util.UUID
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.scim.domain.ScimToken
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String scimBaseUrl
@param List<ScimToken> tokens
@param List<Organization> organizations = List.of()
@param Map<UUID, Organization> organizationsById = Map.of()
@param UUID filterOrganizationId = null
@param Organization filteredOrganization = null
@param Instant nowInstant
@param String minCustomDate
@param String createdScimToken = null
@param String createdScimTokenName = null
@param String scimStatusMessage = null
@param String scimErrorMessage = null

!{
    String basePath = "/admin/realms/" + realm.name() + "/scim";
    String filterOrgIdStr = filterOrganizationId != null ? filterOrganizationId.toString() : "";
    String filteredOrgLabel = filteredOrganization != null
            ? (filteredOrganization.displayName() != null && !filteredOrganization.displayName().isBlank()
                    ? filteredOrganization.displayName()
                    : filteredOrganization.name())
            : "";
}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.scim.title"),
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.scim.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.scim.description", realm.name())}</p>
                </div>
                <button type="button"
                        class="btn shrink-0 self-start sm:self-auto"
                        data-variant="primary"
                        data-dialog-open="create-scim-token-dialog">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.scim.action.createToken")}</span>
                </button>
            </div>

            @if(createdScimToken != null)
                <div id="one-time-scim-token" role="alert" class="rounded-xl border bg-muted/60 p-4 space-y-3">
                    <div class="flex items-start gap-2.5">
                        @template.tag.icon(name = "alert-triangle", className = "size-4 shrink-0 mt-0.5 text-foreground")
                        <div class="space-y-1 min-w-0">
                            <p class="text-sm font-medium text-foreground">
                                ${localizer.localize("admin.scim.token.oneTimeTitle", createdScimTokenName != null ? createdScimTokenName : "")}
                            </p>
                            <p class="text-xs text-foreground/80">${localizer.localize("admin.scim.token.oneTimeWarning")}</p>
                        </div>
                    </div>
                    <div class="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2 min-w-0">
                        <code class="font-mono text-xs text-foreground break-all select-all">${createdScimToken}</code>
                        <button type="button"
                                class="btn shrink-0"
                                data-variant="outline"
                                data-copy-value="${createdScimToken}"
                                data-copied-label="${localizer.text("common.copied")}"
                                aria-label="${localizer.text("common.copy")}"
                                title="${localizer.text("common.copy")}">
                            @template.tag.icon(name = "copy", dataIcon = "inline-start")
                            <span>${localizer.localize("common.copy")}</span>
                        </button>
                    </div>
                </div>
            @endif

            @if(scimErrorMessage != null && !scimErrorMessage.isBlank())
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${scimErrorMessage}</section>
                </div>
            @endif

            @if(scimStatusMessage != null && !scimStatusMessage.isBlank() && createdScimToken == null)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                    <section>${scimStatusMessage}</section>
                </div>
            @endif

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.scim.connection.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.scim.connection.description")}</p>
                </div>
                <div class="grid gap-4 lg:grid-cols-[minmax(0,1fr)_auto] lg:items-end">
                    <div class="space-y-1.5 min-w-0">
                        <span class="block text-xs font-medium text-muted-foreground">${localizer.localize("admin.scim.connection.baseUrl")}</span>
                        <div class="flex items-center justify-between gap-2 rounded-md border bg-muted/40 px-3 py-2 min-w-0">
                            <code id="scim-base-url" class="font-mono text-xs text-foreground break-all select-all">${scimBaseUrl}</code>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="outline"
                                    data-size="xs"
                                    data-copy-value="${scimBaseUrl}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.scim.connection.baseUrl")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy", dataIcon = "inline-start")
                                <span>${localizer.localize("common.copy")}</span>
                            </button>
                        </div>
                    </div>
                    <div class="space-y-1.5">
                        <span class="block text-xs font-medium text-muted-foreground">${localizer.localize("admin.scim.connection.capabilities")}</span>
                        <div class="flex flex-wrap items-center gap-1.5">
                            <span class="badge" data-variant="secondary">${localizer.localize("admin.scim.capability.users")}</span>
                            <span class="badge" data-variant="secondary">${localizer.localize("admin.scim.capability.groups")}</span>
                            <span class="badge font-mono" data-variant="secondary">${localizer.localize("admin.scim.capability.patch")}</span>
                            <span class="badge" data-variant="secondary">${localizer.localize("admin.scim.capability.deprovisioning")}</span>
                        </div>
                    </div>
                </div>
            </section>

            <div class="space-y-4">
                @if(!organizations.isEmpty())
                    <form method="get" action="${basePath}" class="warden-table-toolbar">
                        <label for="scim-org-filter" class="sr-only">${localizer.localize("admin.scim.filter.label")}</label>
                        <select id="scim-org-filter"
                                name="organizationId"
                                class="select w-full sm:max-w-xs"
                                data-auto-submit="true">
                            <option value="" selected="${filterOrganizationId == null}">${localizer.localize("admin.scim.filter.all")}</option>
                            @for(Organization org : organizations)
                                !{String orgLabel = (org.displayName() != null && !org.displayName().isBlank()) ? org.displayName() : org.name();}
                                <option value="${org.id().toString()}" selected="${org.id().equals(filterOrganizationId)}">${orgLabel}</option>
                            @endfor
                        </select>
                        <div class="flex items-center gap-2">
                            <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.scim.filter.apply")}</button>
                            @if(filterOrganizationId != null)
                                <a href="${basePath}" class="btn" data-variant="ghost">
                                    ${localizer.localize("admin.scim.action.clearFilter")}
                                </a>
                            @endif
                        </div>
                    </form>
                @endif

                @if(tokens.isEmpty())
                    @template.components.empty_state(
                        iconName = "arrow-left-right",
                        title = localizer.text("admin.scim.empty.title"),
                        description = filteredOrganization != null
                                ? localizer.text("admin.scim.empty.filteredDescription", filteredOrgLabel)
                                : localizer.text("admin.scim.empty.description"),
                        action = @`
                            <button type="button"
                                    class="btn"
                                    data-variant="outline"
                                    data-dialog-open="create-scim-token-dialog">
                                @template.tag.icon(name = "plus", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.scim.action.createToken")}</span>
                            </button>
                        `
                    )
                @else
                    <div class="warden-table-card">
                        <div class="table-container" tabindex="0">
                            <table class="table">
                                <thead>
                                    <tr>
                                        <th scope="col" class="text-left">${localizer.localize("admin.scim.table.name")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.scim.table.scope")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.scim.table.prefix")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.scim.table.status")}</th>
                                        <th scope="col" class="text-right">${localizer.localize("admin.scim.table.lastUsed")}</th>
                                        <th scope="col" class="text-right hidden md:table-cell">${localizer.localize("admin.scim.table.expires")}</th>
                                        <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.scim.table.created")}</th>
                                        <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @for(ScimToken token : tokens)
                                        !{
                                            String status = token.status(nowInstant);
                                            boolean active = "ACTIVE".equals(status);
                                            Organization scopedOrg = token.organizationId() != null
                                                    ? organizationsById.get(token.organizationId())
                                                    : null;
                                            String scopeOrgLabel = scopedOrg != null
                                                    ? ((scopedOrg.displayName() != null && !scopedOrg.displayName().isBlank())
                                                            ? scopedOrg.displayName()
                                                            : scopedOrg.name())
                                                    : (token.organizationId() != null ? token.organizationId().toString() : "");
                                        }
                                        <tr>
                                            <td class="text-left text-sm font-medium text-foreground align-middle max-w-[14rem] truncate"
                                                title="${token.name()}">
                                                ${token.name()}
                                            </td>
                                            <td class="text-left align-middle whitespace-nowrap">
                                                @if(token.organizationId() != null)
                                                    @if(scopedOrg != null)
                                                        <a href="/admin/realms/${realm.name()}/organizations/${scopedOrg.publicId()}"
                                                           class="badge hover:bg-accent transition-colors"
                                                           data-variant="secondary">
                                                            @template.tag.icon(name = "building-2", className = "size-3 shrink-0")
                                                            <span>${scopeOrgLabel}</span>
                                                        </a>
                                                    @else
                                                        <span class="badge" data-variant="secondary">${scopeOrgLabel}</span>
                                                    @endif
                                                @else
                                                    <span class="badge" data-variant="outline">${localizer.localize("admin.scim.scope.realmWide")}</span>
                                                @endif
                                            </td>
                                            <td class="text-left font-mono text-xs text-muted-foreground align-middle whitespace-nowrap">
                                                ${token.tokenPrefix()}••••
                                            </td>
                                            <td class="text-left align-middle whitespace-nowrap">
                                                @if("REVOKED".equals(status))
                                                    @template.tag.statusBadge(variant = "danger", label = @`${localizer.localize("admin.scim.badge.revoked")}`)
                                                @elseif("EXPIRED".equals(status))
                                                    @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.scim.badge.expired")}`)
                                                @else
                                                    @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("admin.scim.badge.active")}`)
                                                @endif
                                            </td>
                                            <td class="text-right text-xs text-muted-foreground tabular-nums whitespace-nowrap align-middle">
                                                ${token.lastUsedAt() != null ? AdminLayoutModel.formatTimestamp(token.lastUsedAt()) : localizer.text("admin.scim.value.never")}
                                            </td>
                                            <td class="text-right text-xs text-muted-foreground tabular-nums whitespace-nowrap align-middle hidden md:table-cell">
                                                ${token.expiresAt() != null ? AdminLayoutModel.formatTimestamp(token.expiresAt()) : localizer.text("admin.scim.value.never")}
                                            </td>
                                            <td class="text-right text-xs text-muted-foreground tabular-nums whitespace-nowrap align-middle hidden lg:table-cell">
                                                ${AdminLayoutModel.formatTimestamp(token.createdAt())}
                                            </td>
                                            <td class="text-right whitespace-nowrap align-middle">
                                                @if(active)
                                                    <form method="post" action="${basePath}/tokens/${token.id().toString()}/revoke" class="inline-block">
                                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                        @if(filterOrganizationId != null)
                                                            <input type="hidden" name="filterOrganizationId" value="${filterOrgIdStr}">
                                                        @endif
                                                        <button type="button"
                                                                class="btn text-muted-foreground hover:text-destructive"
                                                                data-variant="ghost"
                                                                data-size="xs"
                                                                data-confirm-submit="true"
                                                                data-confirm-title="${localizer.text("admin.scim.revoke.confirmTitle")}"
                                                                data-confirm-message="${localizer.text("admin.scim.revoke.confirmMessage", token.name())}"
                                                                data-confirm-action="${localizer.text("admin.scim.action.revoke")}">
                                                            ${localizer.localize("admin.scim.action.revoke")}
                                                        </button>
                                                    </form>
                                                @else
                                                    <form method="post" action="${basePath}/tokens/${token.id().toString()}/delete" class="inline-block">
                                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                        @if(filterOrganizationId != null)
                                                            <input type="hidden" name="filterOrganizationId" value="${filterOrgIdStr}">
                                                        @endif
                                                        <button type="button"
                                                                class="btn text-muted-foreground hover:text-destructive"
                                                                data-variant="ghost"
                                                                data-size="xs"
                                                                data-confirm-submit="true"
                                                                data-confirm-title="${localizer.text("admin.scim.delete.confirmTitle")}"
                                                                data-confirm-message="${localizer.text("admin.scim.delete.confirmMessage", token.name())}"
                                                                data-confirm-action="${localizer.text("admin.scim.action.delete")}">
                                                            @template.tag.icon(name = "trash", className = "size-3 shrink-0", dataIcon = "inline-start")
                                                            <span>${localizer.localize("admin.scim.action.delete")}</span>
                                                        </button>
                                                    </form>
                                                @endif
                                            </td>
                                        </tr>
                                    @endfor
                                </tbody>
                            </table>
                        </div>
                    </div>
                @endif
            </div>

            <dialog id="create-scim-token-dialog"
                    class="dialog"
                    aria-labelledby="create-scim-token-dialog-title"
                    aria-describedby="create-scim-token-dialog-desc"
                    data-reset-on-close="true"
                    data-reset-form-on-close="true">
                <div class="sm:max-w-md">
                    <header>
                        <h2 id="create-scim-token-dialog-title">${localizer.localize("admin.scim.modal.title")}</h2>
                        <p id="create-scim-token-dialog-desc">${localizer.localize("admin.scim.modal.description")}</p>
                    </header>
                    <section>
                        <form id="create-scim-token-form" method="post" action="${basePath}/tokens" class="space-y-4">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            @if(filterOrganizationId != null)
                                <input type="hidden" name="filterOrganizationId" value="${filterOrgIdStr}">
                            @endif

                            <div class="field gap-2">
                                <label for="scim-token-name" class="label">${localizer.localize("admin.scim.field.name")}</label>
                                <input id="scim-token-name"
                                       name="name"
                                       type="text"
                                       required
                                       maxlength="${ScimToken.MAX_NAME_LENGTH}"
                                       placeholder="${localizer.text("admin.scim.field.namePlaceholder")}"
                                       class="input w-full"
                                       autocomplete="off">
                            </div>

                            <div class="field gap-2">
                                <label for="scim-token-scope" class="label">${localizer.localize("admin.scim.field.scope")}</label>
                                <select id="scim-token-scope" name="organizationId" class="select w-full">
                                    <option value="" selected="${filterOrganizationId == null}">${localizer.localize("admin.scim.field.scopeRealmWide")}</option>
                                    @for(Organization org : organizations)
                                        !{String orgLabel = (org.displayName() != null && !org.displayName().isBlank()) ? org.displayName() : org.name();}
                                        <option value="${org.id().toString()}" selected="${org.id().equals(filterOrganizationId)}">${orgLabel}</option>
                                    @endfor
                                </select>
                                <p class="text-xs text-muted-foreground">${localizer.localize("admin.scim.field.scopeHelp")}</p>
                            </div>

                            <div class="field gap-2">
                                <label for="scim-token-expiration" class="label">${localizer.localize("admin.scim.field.expiration")}</label>
                                <select id="scim-token-expiration" name="expirationPreset" class="select w-full" data-default-value="never">
                                    <option value="never" selected>${localizer.localize("admin.scim.expiration.never")}</option>
                                    <option value="30d">${localizer.localize("admin.scim.expiration.30d")}</option>
                                    <option value="90d">${localizer.localize("admin.scim.expiration.90d")}</option>
                                    <option value="365d">${localizer.localize("admin.scim.expiration.365d")}</option>
                                    <option value="custom">${localizer.localize("admin.scim.expiration.custom")}</option>
                                </select>
                            </div>

                            <div class="field gap-2 hidden"
                                 data-reveal-for-select="expirationPreset"
                                 data-reveal-value="custom"
                                 data-disable-when-hidden="true">
                                <label for="scim-token-custom-date" class="label">${localizer.localize("admin.scim.field.customDate")}</label>
                                <input id="scim-token-custom-date"
                                       name="customExpiresAt"
                                       type="date"
                                       min="${minCustomDate}"
                                       required
                                       disabled
                                       class="input w-full tabular-nums">
                                <p class="text-xs text-muted-foreground">${localizer.localize("admin.scim.field.customDateHelp")}</p>
                            </div>
                        </form>
                    </section>
                    <footer>
                        <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                        <button type="submit" form="create-scim-token-form" class="btn" data-variant="primary">
                            ${localizer.localize("admin.scim.action.createToken")}
                        </button>
                    </footer>
                    <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-dialog-close>
                        @template.tag.icon(name = "close")
                    </button>
                </div>
            </dialog>
        </div>
    `
)
