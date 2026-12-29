@import java.util.List
@import java.util.Map
@import java.util.UUID
@import com.yigitucun.warden.admin.web.AdminAuditLogController
@import com.yigitucun.warden.admin.web.AdminConnectedAccountView
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.audit.application.AuditLogPage
@import com.yigitucun.warden.audit.domain.AuditLog
@import com.yigitucun.warden.group.application.GroupPage
@import com.yigitucun.warden.group.application.InheritedUserRole
@import com.yigitucun.warden.mfa.domain.UserTrustedDevice
@import com.yigitucun.warden.passkey.domain.UserPasskey
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.application.RolePage
@import com.yigitucun.warden.session.domain.UserSession
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param String activeTab = "details"
@param boolean hasPassword
@param boolean mfaEnabled = false
@param List<UserPasskey> passkeys = List.of()
@param boolean smtpEnabled = false
@param GroupPage groupPage = null
@param String groupSearchQuery = ""
@param RolePage rolePage = null
@param String roleSearchQuery = ""
@param List<InheritedUserRole> inheritedOnlyRoles = List.of()
@param Map<UUID, List<String>> inheritedSourcesByRoleId = Map.of()
@param List<String> effectivePermissions = List.of()
@param List<UserSession> activeSessions = List.of()
@param List<UserTrustedDevice> trustedDevices = List.of()
@param List<AdminConnectedAccountView> connectedAccounts = List.of()
@param AuditLogPage historyPage = null
@param String rawJson = "{}"
@param String publicMetadataJson = "{}"
@param String privateMetadataJson = "{}"
@param String metadataErrorMessage = null
@param String metadataStatusMessage = null
@param String email = ""
@param String firstName = ""
@param String lastName = ""
@param String editErrorMessage = null
@param String editStatusMessage = null
@param String passwordErrorMessage = null
@param String passwordStatusMessage = null
@param String mfaStatusMessage = null
@param String groupsErrorMessage = null
@param String groupsStatusMessage = null
@param String rolesErrorMessage = null
@param String rolesStatusMessage = null
@param String sessionsStatusMessage = null
@param String trustedDevicesStatusMessage = null
@param String statusUpdateMessage = null
@param String verificationStatusMessage = null
@param String deleteErrorMessage = null

!{String userId = user.id().toString();}
!{String baseUrl = "/admin/realms/" + realm.name() + "/users/" + userId;}
!{String initial = user.username() != null && !user.username().isEmpty() ? user.username().substring(0, 1).toUpperCase() : "?";}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = user.username(),
    includeDropdownMenu = true,
    includePasskeys = true,
    content = @`
        <div class="space-y-6">
            <div class="space-y-4">
                <a href="/admin/realms/${realm.name()}/users" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.users.action.backToList")}</span>
                </a>

                <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
                    <div class="flex items-start gap-4 min-w-0">
                        <span class="avatar size-12" aria-hidden="true">
                            <span class="text-lg font-semibold text-foreground">${initial}</span>
                        </span>
                        <div class="space-y-1.5 min-w-0">
                            <div class="flex flex-wrap items-center gap-2">
                                <h1 class="text-2xl font-semibold tracking-tight break-words">${user.username()}</h1>
                                @if(user.enabled())
                                    @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                                @else
                                    @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                @endif
                            </div>
                            @if(user.email() != null && !user.email().isBlank())
                                <p class="text-sm text-muted-foreground break-all">${user.email()}</p>
                            @endif
                            <div class="flex flex-wrap items-center gap-1.5">
                                <span class="badge font-mono" data-variant="secondary">
                                    <span>${localizer.localize("admin.users.detail.userIdLabel")}: ${userId}</span>
                                </span>
                                <button type="button"
                                        class="btn shrink-0"
                                        data-variant="ghost"
                                        data-size="icon-xs"
                                        data-copy-value="${userId}"
                                        data-copied-label="${localizer.text("common.copied")}"
                                        aria-label="${localizer.text("common.copy")} ${localizer.text("admin.users.field.id")}"
                                        title="${localizer.text("common.copy")}">
                                    @template.tag.icon(name = "copy", className = "size-3.5 shrink-0")
                                </button>
                            </div>
                        </div>
                    </div>

                    @if(layout.canEditActiveRealm())
                    <div id="user-detail-actions" class="dropdown-menu shrink-0 self-start">
                        <button type="button"
                                id="user-detail-actions-trigger"
                                class="btn"
                                data-variant="primary"
                                aria-haspopup="menu"
                                aria-controls="user-detail-actions-menu"
                                aria-expanded="false">
                            <span>${localizer.localize("common.actions")}</span>
                            @template.tag.icon(name = "chevron-down", dataIcon = "inline-end")
                        </button>
                        <div id="user-detail-actions-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[13rem]">
                            <div role="menu" id="user-detail-actions-menu" aria-labelledby="user-detail-actions-trigger">
                                <a href="${baseUrl}?tab=security" role="menuitem">
                                    <span>${localizer.localize("admin.users.action.changePassword")}</span>
                                </a>
                                @if(smtpEnabled && user.email() != null && !user.emailVerified())
                                    <form method="post" action="${baseUrl}/send-verification-email" class="w-full">
                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                        <button type="submit" role="menuitem" class="w-full text-left">
                                            <span>${localizer.localize("admin.users.action.sendVerificationEmail")}</span>
                                        </button>
                                    </form>
                                @endif
                                <hr role="separator" />
                                <form method="post" action="${baseUrl}/status" class="w-full">
                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                    <input type="hidden" name="enabled" value="${user.enabled() ? "false" : "true"}">
                                    <input type="hidden" name="view" value="detail">
                                    <button type="submit" role="menuitem" class="w-full text-left">
                                        @if(user.enabled())
                                            <span>${localizer.localize("common.disable")}</span>
                                        @else
                                            <span>${localizer.localize("common.enable")}</span>
                                        @endif
                                    </button>
                                </form>
                                <form method="post"
                                      action="${baseUrl}/delete"
                                      hx-delete="${baseUrl}"
                                      hx-confirm="${localizer.text("admin.users.danger.confirm", user.username())}"
                                      class="w-full">
                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                    <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                                        <span>${localizer.localize("common.delete")}</span>
                                    </button>
                                </form>
                            </div>
                        </div>
                    </div>
                    @endif
                </div>
            </div>


            <div class="border-b border-border overflow-x-auto">
                <nav aria-label="${localizer.text("admin.users.tabs.label")}" class="tabs h-auto pb-1.5 min-w-max gap-4" data-variant="line">
                    <a href="${baseUrl}?tab=details"
                       aria-current="${"details".equals(activeTab) ? "page" : null}"
                       class="px-1 py-2">
                        ${localizer.localize("admin.users.tabs.details")}
                    </a>
                    <a href="${baseUrl}?tab=metadata"
                       aria-current="${"metadata".equals(activeTab) ? "page" : null}"
                       class="px-1 py-2">
                        ${localizer.localize("admin.users.tabs.metadata")}
                    </a>
                    <a href="${baseUrl}?tab=sessions"
                       aria-current="${"sessions".equals(activeTab) ? "page" : null}"
                       class="px-1 py-2">
                        ${localizer.localize("admin.users.tabs.sessions")}
                    </a>
                    <a href="${baseUrl}?tab=history"
                       aria-current="${"history".equals(activeTab) ? "page" : null}"
                       class="px-1 py-2">
                        ${localizer.localize("admin.users.tabs.history")}
                    </a>
                    <a href="${baseUrl}?tab=raw-json"
                       aria-current="${"raw-json".equals(activeTab) ? "page" : null}"
                       class="px-1 py-2">
                        ${localizer.localize("admin.users.tabs.rawJson")}
                    </a>
                    <a href="${baseUrl}?tab=groups"
                       aria-current="${"groups".equals(activeTab) ? "page" : null}"
                       class="px-1 py-2">
                        ${localizer.localize("admin.users.tabs.groups")}
                    </a>
                    <a href="${baseUrl}?tab=roles"
                       aria-current="${"roles".equals(activeTab) ? "page" : null}"
                       class="px-1 py-2">
                        ${localizer.localize("admin.users.tabs.roles")}
                    </a>
                    <a href="${baseUrl}?tab=security"
                       aria-current="${"security".equals(activeTab) ? "page" : null}"
                       class="px-1 py-2">
                        ${localizer.localize("admin.users.tabs.security")}
                    </a>
                    <a href="${baseUrl}?tab=connected-accounts"
                       aria-current="${"connected-accounts".equals(activeTab) ? "page" : null}"
                       class="px-1 py-2">
                        ${localizer.localize("admin.users.tabs.connectedAccounts")}
                    </a>
                </nav>
            </div>

            @if("details".equals(activeTab))
                <div class="w-full space-y-6">
                    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.metadata.title")}</h2>
                        <dl class="grid gap-4 lg:grid-cols-2">
                            <div class="space-y-1 min-w-0">
                                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.users.field.username")}</dt>
                                <dd class="flex items-center gap-1.5 min-w-0">
                                    <span class="font-mono text-xs text-foreground break-all">${user.username()}</span>
                                    <button type="button"
                                            class="btn shrink-0"
                                            data-variant="ghost"
                                            data-size="icon-xs"
                                            data-copy-value="${user.username()}"
                                            data-copied-label="${localizer.text("common.copied")}"
                                            aria-label="${localizer.text("common.copy")} ${localizer.text("admin.users.field.username")}"
                                            title="${localizer.text("common.copy")}">
                                        @template.tag.icon(name = "copy")
                                    </button>
                                </dd>
                            </div>
                            <div class="space-y-1">
                                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.users.detail.emailVerification")}</dt>
                                <dd>
                                    @if(user.emailVerified())
                                        @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("admin.users.status.emailVerified")}`)
                                    @else
                                        @template.tag.statusBadge(variant = "warning", label = @`${localizer.localize("admin.users.status.emailUnverified")}`)
                                    @endif
                                </dd>
                            </div>
                            <div class="space-y-1">
                                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.createdAt")}</dt>
                                <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(user.createdAt())}</dd>
                            </div>
                            <div class="space-y-1">
                                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.updatedAt")}</dt>
                                <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(user.updatedAt())}</dd>
                            </div>
                        </dl>
                    </section>

                    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                        <div class="space-y-1">
                            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.profile.title")}</h2>
                            <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.profile.description")}</p>
                        </div>
                        @template.pages.admin.users.editForm(
                            localizer = localizer,
                            layout = layout,
                            realm = realm,
                            user = user,
                            email = email,
                            firstName = firstName,
                            lastName = lastName,
                            editErrorMessage = editErrorMessage,
                            editStatusMessage = editStatusMessage
                        )
                    </section>

                    @template.pages.admin.users.statusSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        statusUpdateMessage = statusUpdateMessage
                    )
                </div>

            @elseif("metadata".equals(activeTab))
                <div class="w-full">
                    @template.pages.admin.users.metadataSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        publicMetadataJson = publicMetadataJson,
                        privateMetadataJson = privateMetadataJson,
                        metadataErrorMessage = metadataErrorMessage,
                        metadataStatusMessage = metadataStatusMessage
                    )
                </div>

            @elseif("sessions".equals(activeTab))
                <div class="w-full space-y-6">
                    @template.pages.admin.users.sessionsSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        activeSessions = activeSessions,
                        sessionsStatusMessage = sessionsStatusMessage
                    )

                    @template.pages.admin.users.trustedDevicesSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        trustedDevices = trustedDevices,
                        trustedDevicesStatusMessage = trustedDevicesStatusMessage
                    )
                </div>

            @elseif("history".equals(activeTab))
                <div class="w-full space-y-4">
                    <div class="space-y-1">
                        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.history.title")}</h2>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.history.description")}</p>
                    </div>
                    <div class="rounded-xl border bg-card overflow-hidden">
                        @if(historyPage == null || historyPage.items().isEmpty())
                            <div class="p-6">
                                @template.components.empty_state(
                                    iconName = "activity",
                                    title = localizer.text("admin.users.history.empty.title"),
                                    description = localizer.text("admin.users.history.empty.description"),
                                    bordered = false
                                )
                            </div>
                        @else
                            <div class="table-container" tabindex="0">
                                <table class="table">
                                    <thead>
                                        <tr>
                                            <th scope="col" class="text-left">${localizer.localize("admin.users.history.table.event")}</th>
                                            <th scope="col" class="text-left">${localizer.localize("admin.users.history.table.when")}</th>
                                            <th scope="col" class="text-left">${localizer.localize("admin.users.history.table.details")}</th>
                                            <th scope="col" class="text-right hidden md:table-cell">${localizer.localize("admin.users.history.table.ip")}</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        @for(AuditLog entry : historyPage.items())
                                            <tr>
                                                <td class="text-left whitespace-nowrap">
                                                    <span class="badge font-mono" data-variant="${AdminAuditLogController.badgeVariant(entry.action())}">
                                                        ${entry.action()}
                                                    </span>
                                                </td>
                                                <td class="text-left text-sm text-muted-foreground tabular-nums whitespace-nowrap">
                                                    ${AdminLayoutModel.formatTimestamp(entry.createdAt())}
                                                </td>
                                                <td class="text-left">
                                                    <div class="flex flex-col gap-0.5 min-w-0">
                                                        @if(entry.targetId() != null)
                                                            <span class="font-mono text-xs text-foreground max-w-[20rem] truncate">
                                                                @if(entry.targetType() != null)${entry.targetType()}: @endif${entry.targetId()}
                                                            </span>
                                                        @else
                                                            <span class="text-sm text-muted-foreground">—</span>
                                                        @endif
                                                        @if(entry.details() != null)
                                                            <span class="text-xs text-muted-foreground max-w-[22rem] truncate">${entry.details()}</span>
                                                        @endif
                                                    </div>
                                                </td>
                                                <td class="text-right font-mono text-xs text-muted-foreground whitespace-nowrap hidden md:table-cell">
                                                    ${entry.ipAddress() != null ? entry.ipAddress() : "—"}
                                                </td>
                                            </tr>
                                        @endfor
                                    </tbody>
                                </table>
                            </div>
                            <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                                <p class="text-xs text-muted-foreground tabular-nums">
                                    ${localizer.localize("admin.audit.pagination.summary", historyPage.page() + 1, Math.max(historyPage.totalPages(), 1), historyPage.totalItems())}
                                </p>
                                <div class="flex items-center gap-2">
                                    @if(historyPage.hasPrevious())
                                        <a href="${baseUrl}?tab=history&historyPage=${historyPage.page() - 1}&historySize=${historyPage.pageSize()}"
                                           class="btn"
                                           data-variant="outline">
                                            ${localizer.localize("admin.users.history.pagination.newer")}
                                        </a>
                                    @else
                                        <button type="button" class="btn" data-variant="outline" disabled>
                                            ${localizer.localize("admin.users.history.pagination.newer")}
                                        </button>
                                    @endif
                                    @if(historyPage.hasNext())
                                        <a href="${baseUrl}?tab=history&historyPage=${historyPage.page() + 1}&historySize=${historyPage.pageSize()}"
                                           class="btn"
                                           data-variant="outline">
                                            ${localizer.localize("admin.users.history.pagination.older")}
                                        </a>
                                    @else
                                        <button type="button" class="btn" data-variant="outline" disabled>
                                            ${localizer.localize("admin.users.history.pagination.older")}
                                        </button>
                                    @endif
                                </div>
                            </div>
                        @endif
                    </div>
                </div>

            @elseif("raw-json".equals(activeTab))
                <div class="w-full space-y-4">
                    <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <div class="space-y-1">
                            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.rawJson.title")}</h2>
                            <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.rawJson.description")}</p>
                        </div>
                        <button type="button"
                                class="btn shrink-0 self-start sm:self-auto"
                                data-variant="outline"
                                data-copy-value="${rawJson}"
                                data-copied-label="${localizer.text("common.copied")}">
                            @template.tag.icon(name = "copy", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.users.rawJson.copy")}</span>
                        </button>
                    </div>
                    <div class="code-block" data-size="sm">
                        <pre><code>${rawJson}</code></pre>
                    </div>
                </div>

            @elseif("groups".equals(activeTab))
                <div class="w-full">
                    @template.pages.admin.users.groupsSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        groupPage = groupPage,
                        groupSearchQuery = groupSearchQuery,
                        groupsErrorMessage = groupsErrorMessage,
                        groupsStatusMessage = groupsStatusMessage
                    )
                </div>

            @elseif("roles".equals(activeTab))
                <div class="w-full">
                    @template.pages.admin.users.rolesSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        rolePage = rolePage,
                        roleSearchQuery = roleSearchQuery,
                        inheritedOnlyRoles = inheritedOnlyRoles,
                        inheritedSourcesByRoleId = inheritedSourcesByRoleId,
                        effectivePermissions = effectivePermissions,
                        rolesErrorMessage = rolesErrorMessage,
                        rolesStatusMessage = rolesStatusMessage
                    )
                </div>

            @elseif("security".equals(activeTab))
                <div class="w-full space-y-6">
                    @template.pages.admin.users.passwordSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        hasPassword = hasPassword,
                        passwordErrorMessage = passwordErrorMessage,
                        passwordStatusMessage = passwordStatusMessage
                    )

                    @template.pages.admin.users.mfaSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        mfaEnabled = mfaEnabled,
                        mfaStatusMessage = mfaStatusMessage
                    )

                    @template.pages.admin.users.passkeysSection(
                        localizer = localizer,
                        realm = realm,
                        user = user,
                        passkeys = passkeys
                    )

                    @template.pages.admin.users.dangerSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        deleteErrorMessage = deleteErrorMessage
                    )
                </div>

            @elseif("connected-accounts".equals(activeTab))
                <div class="w-full space-y-4">
                    <div class="space-y-1">
                        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.connectedAccounts.title")}</h2>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.connectedAccounts.description")}</p>
                    </div>
                    <div class="rounded-xl border bg-card overflow-hidden">
                        @if(connectedAccounts.isEmpty())
                            <div class="p-6">
                                @template.components.empty_state(
                                    iconName = "link-2",
                                    title = localizer.text("admin.users.connectedAccounts.empty.title"),
                                    description = localizer.text("admin.users.connectedAccounts.empty.description"),
                                    bordered = false
                                )
                            </div>
                        @else
                            <div class="table-container" tabindex="0">
                                <table class="table">
                                    <thead>
                                        <tr>
                                            <th scope="col" class="text-left">${localizer.localize("admin.users.connectedAccounts.table.provider")}</th>
                                            <th scope="col" class="text-left">${localizer.localize("admin.users.connectedAccounts.table.externalId")}</th>
                                            <th scope="col" class="text-left">${localizer.localize("admin.users.connectedAccounts.table.email")}</th>
                                            <th scope="col" class="text-right">${localizer.localize("admin.users.connectedAccounts.table.linkedAt")}</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        @for(AdminConnectedAccountView account : connectedAccounts)
                                            <tr>
                                                <td class="text-left">
                                                    <div class="flex items-center gap-2.5 min-w-0">
                                                        @template.tag.icon(name = account.providerIconName(), className = "size-4 shrink-0 text-foreground")
                                                        <div class="flex flex-col gap-0.5 min-w-0">
                                                            <span class="font-medium text-foreground">${account.providerDisplayName()}</span>
                                                            <span class="font-mono text-xs text-muted-foreground">${account.providerAlias()}</span>
                                                        </div>
                                                    </div>
                                                </td>
                                                <td class="text-left font-mono text-xs text-foreground max-w-[14rem] truncate" title="${account.externalUserId()}">${account.externalUserId()}</td>
                                                <td class="text-left text-sm text-muted-foreground max-w-[16rem] truncate" title="${account.externalEmail() != null ? account.externalEmail() : ""}">${account.externalEmail() != null ? account.externalEmail() : "—"}</td>
                                                <td class="text-right text-sm text-muted-foreground tabular-nums whitespace-nowrap">
                                                    ${AdminLayoutModel.formatTimestamp(account.createdAt())}
                                                </td>
                                            </tr>
                                        @endfor
                                    </tbody>
                                </table>
                            </div>
                        @endif
                    </div>
                </div>
            @endif
        </div>
    `
)
