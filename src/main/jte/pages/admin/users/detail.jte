@import java.util.List
@import java.util.Map
@import java.util.UUID
@import com.yigitucun.warden.admin.web.AdminAuditLogController
@import com.yigitucun.warden.admin.web.AdminConnectedAccountView
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.audit.application.AuditLogPage
@import com.yigitucun.warden.audit.domain.AuditLog
@import com.yigitucun.warden.group.application.InheritedUserRole
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.passkey.domain.UserPasskey
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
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
@param List<Group> assignedGroups = List.of()
@param List<Group> availableGroups = List.of()
@param List<Role> assignedRoles = List.of()
@param List<InheritedUserRole> inheritedOnlyRoles = List.of()
@param Map<UUID, List<String>> inheritedSourcesByRoleId = Map.of()
@param List<Role> availableRoles = List.of()
@param List<UserSession> activeSessions = List.of()
@param List<AdminConnectedAccountView> connectedAccounts = List.of()
@param AuditLogPage historyPage = null
@param String rawJson = "{}"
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
                        <div class="flex size-12 shrink-0 items-center justify-center rounded-full bg-muted text-lg font-semibold text-foreground" aria-hidden="true">
                            ${initial}
                        </div>
                        <div class="space-y-1.5 min-w-0">
                            <div class="flex flex-wrap items-center gap-2">
                                <h1 class="text-2xl font-semibold tracking-tight break-words">${user.username()}</h1>
                                @if(user.enabled())
                                    <span class="badge" data-variant="outline">${localizer.localize("common.enabled")}</span>
                                @else
                                    <span class="badge" data-variant="destructive">${localizer.localize("common.disabled")}</span>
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
                                    <button type="submit" role="menuitem" class="w-full text-left text-destructive">
                                        <span>${localizer.localize("common.delete")}</span>
                                    </button>
                                </form>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            @if(verificationStatusMessage != null)
                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                    <section>${verificationStatusMessage}</section>
                </div>
            @endif

            <nav aria-label="${localizer.text("admin.users.tabs.label")}" class="border-b overflow-x-auto">
                <div class="flex items-center gap-6 min-w-max">
                    <a href="${baseUrl}?tab=details"
                       aria-current="${"details".equals(activeTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"details".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("admin.users.tabs.details")}
                    </a>
                    <a href="${baseUrl}?tab=sessions"
                       aria-current="${"sessions".equals(activeTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"sessions".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("admin.users.tabs.sessions")}
                    </a>
                    <a href="${baseUrl}?tab=history"
                       aria-current="${"history".equals(activeTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"history".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("admin.users.tabs.history")}
                    </a>
                    <a href="${baseUrl}?tab=raw-json"
                       aria-current="${"raw-json".equals(activeTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"raw-json".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("admin.users.tabs.rawJson")}
                    </a>
                    <a href="${baseUrl}?tab=groups"
                       aria-current="${"groups".equals(activeTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"groups".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("admin.users.tabs.groups")}
                    </a>
                    <a href="${baseUrl}?tab=roles"
                       aria-current="${"roles".equals(activeTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"roles".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("admin.users.tabs.roles")}
                    </a>
                    <a href="${baseUrl}?tab=security"
                       aria-current="${"security".equals(activeTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"security".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("admin.users.tabs.security")}
                    </a>
                    <a href="${baseUrl}?tab=connected-accounts"
                       aria-current="${"connected-accounts".equals(activeTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"connected-accounts".equals(activeTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("admin.users.tabs.connectedAccounts")}
                    </a>
                </div>
            </nav>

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
                                        <span class="badge" data-variant="outline">${localizer.localize("admin.users.status.emailVerified")}</span>
                                    @else
                                        <span class="badge" data-variant="secondary">${localizer.localize("admin.users.status.emailUnverified")}</span>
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

            @elseif("sessions".equals(activeTab))
                <div class="w-full">
                    @template.pages.admin.users.sessionsSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        activeSessions = activeSessions,
                        sessionsStatusMessage = sessionsStatusMessage
                    )
                </div>

            @elseif("history".equals(activeTab))
                <div class="w-full space-y-4">
                    <div class="space-y-1">
                        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.history.title")}</h2>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.history.description")}</p>
                    </div>
                    <div class="rounded-xl border bg-card overflow-hidden md:overflow-visible">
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
                                            <th scope="col" class="text-right">${localizer.localize("admin.users.history.table.ip")}</th>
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
                                                <td class="text-right font-mono text-xs text-muted-foreground whitespace-nowrap">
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
                    <pre class="rounded-xl border bg-zinc-950 text-zinc-100 p-4 sm:p-5 text-xs font-mono overflow-x-auto leading-relaxed"><code>${rawJson}</code></pre>
                </div>

            @elseif("groups".equals(activeTab))
                <div class="w-full">
                    @template.pages.admin.users.groupsSection(
                        localizer = localizer,
                        layout = layout,
                        realm = realm,
                        user = user,
                        assignedGroups = assignedGroups,
                        availableGroups = availableGroups,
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
                        assignedRoles = assignedRoles,
                        inheritedOnlyRoles = inheritedOnlyRoles,
                        inheritedSourcesByRoleId = inheritedSourcesByRoleId,
                        availableRoles = availableRoles,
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
                    <div class="rounded-xl border bg-card overflow-hidden md:overflow-visible">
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
                                                <td class="text-left font-mono text-xs text-foreground">${account.externalUserId()}</td>
                                                <td class="text-left text-sm text-muted-foreground">${account.externalEmail() != null ? account.externalEmail() : "—"}</td>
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
