@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout

!{
    String nav = layout.activeNav() != null ? layout.activeNav() : "";
    String realmName = layout.activeRealm().name();
    String activeGroup = layout.activeSidebarGroup();

    boolean isDirectoryActive = "directory".equals(activeGroup);
    boolean isApplicationsActive = "applications".equals(activeGroup);
    boolean isSecurityActive = "security".equals(activeGroup);
    boolean isMonitoringActive = "monitoring".equals(activeGroup);
    boolean isConfigurationActive = "configuration".equals(activeGroup);

    boolean showDelegatedAdmins = layout.canManageRealms() && !layout.activeRealm().isMaster();
    boolean showGlobalRealms = layout.canManageRealms();

    boolean showDirectoryGroup = true;
    boolean showApplicationsGroup = true;
    boolean showSecurityGroup = true;
    boolean showMonitoringGroup = true;
    boolean showConfigurationGroup = true;
    boolean showGlobalSection = showGlobalRealms;
}

<aside id="sidebar" class="sidebar" data-side="left" aria-hidden="false" hx-boost="true">
    <nav aria-label="${localizer.text("admin.nav.label")}" class="w-64 border-r bg-sidebar flex flex-col h-full">
        <header class="h-14 shrink-0 border-b px-4 flex flex-row items-center">
            <a href="/admin?realm=${realmName}" class="flex items-center gap-2 font-semibold tracking-tight text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-md">
                @template.tag.icon(name = "logo", className = "size-5 shrink-0")
                <span>${localizer.localize("app.name")}</span>
            </a>
        </header>

        <section class="sidebar-compact min-h-0 flex-1 overflow-y-auto py-2">
            <div class="px-2 pt-1 pb-1.5" data-sidebar-search="true">
                <button type="button"
                        id="warden-command-trigger"
                        data-command-open="true"
                        aria-haspopup="dialog"
                        aria-controls="warden-command-dialog"
                        aria-label="${localizer.text("admin.header.command.ariaLabel")}"
                        class="flex h-8 w-full items-center justify-between gap-2 rounded-md border border-input bg-background/60 px-2.5 text-xs text-muted-foreground hover:bg-sidebar-accent hover:text-foreground transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                    <span class="flex items-center gap-2 min-w-0">
                        @template.tag.icon(name = "search", className = "size-3.5 shrink-0")
                        <span class="truncate">${localizer.localize("admin.sidebar.command.trigger")}</span>
                    </span>
                    <kbd data-command-shortcut class="inline-flex h-5 shrink-0 items-center rounded border border-border bg-muted/60 px-1.5 font-mono text-[10px] font-medium text-muted-foreground">⌘K</kbd>
                </button>
            </div>

            <div role="group">
                <ul>
                    <li>
                        <a href="/admin?realm=${realmName}"
                           aria-current="${"overview".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "overview")
                            <span>${localizer.localize("admin.nav.overview")}</span>
                        </a>
                    </li>
                </ul>
            </div>

            @if(showDirectoryGroup)
                <div role="group"
                     data-sidebar-group="directory"
                     data-group-active="${isDirectoryActive ? "true" : "false"}"
                     data-default-collapsed="true"
                     aria-labelledby="admin-nav-directory">
                    <button type="button"
                            id="admin-nav-directory"
                            class="sidebar-group-toggle"
                            data-sidebar-group-toggle="directory"
                            data-keep-mobile-sidebar-open="true"
                            aria-expanded="${isDirectoryActive ? "true" : "false"}"
                            aria-controls="admin-nav-list-directory">
                        <span>${localizer.localize("admin.nav.section.directory")}</span>
                        @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 sidebar-group-chevron")
                    </button>
                    <ul id="admin-nav-list-directory"
                        class="${isDirectoryActive ? null : "hidden"}"
                        hidden="${!isDirectoryActive}">
                        <li>
                            <a href="/admin/realms/${realmName}/users"
                               aria-current="${"users".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "users")
                                <span>${localizer.localize("admin.nav.users")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/organizations"
                               aria-current="${"organizations".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "building-2")
                                <span>${localizer.localize("admin.nav.organizations")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/groups"
                               aria-current="${"groups".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "groups")
                                <span>${localizer.localize("admin.nav.groups")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/roles"
                               aria-current="${"roles".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "shield")
                                <span>${localizer.localize("admin.nav.roles")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/permissions"
                               aria-current="${"permissions".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "key-round")
                                <span>${localizer.localize("admin.nav.permissions")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/invitations"
                               aria-current="${"invitations".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "send")
                                <span>${localizer.localize("admin.nav.invitations")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/waitlist"
                               aria-current="${"waitlist".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "user-plus")
                                <span>${localizer.localize("admin.nav.waitlist")}</span>
                            </a>
                        </li>
                        @if(layout.canEditActiveRealm())
                            <li>
                                <a href="/admin/realms/${realmName}/scim"
                                   aria-current="${"scim".equals(nav) ? "page" : null}">
                                    @template.tag.icon(name = "arrow-left-right")
                                    <span>${localizer.localize("admin.nav.scim")}</span>
                                </a>
                            </li>
                        @endif
                    </ul>
                </div>
            @endif

            @if(showApplicationsGroup)
                <div role="group"
                     data-sidebar-group="applications"
                     data-group-active="${isApplicationsActive ? "true" : "false"}"
                     data-default-collapsed="true"
                     aria-labelledby="admin-nav-applications">
                    <button type="button"
                            id="admin-nav-applications"
                            class="sidebar-group-toggle"
                            data-sidebar-group-toggle="applications"
                            data-keep-mobile-sidebar-open="true"
                            aria-expanded="${isApplicationsActive ? "true" : "false"}"
                            aria-controls="admin-nav-list-applications">
                        <span>${localizer.localize("admin.nav.section.applications")}</span>
                        @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 sidebar-group-chevron")
                    </button>
                    <ul id="admin-nav-list-applications"
                        class="${isApplicationsActive ? null : "hidden"}"
                        hidden="${!isApplicationsActive}">
                        <li>
                            <a href="/admin/realms/${realmName}/clients"
                               aria-current="${"clients".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "clients")
                                <span>${localizer.localize("admin.nav.clients")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/apis"
                               aria-current="${"apis".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "server")
                                <span>${localizer.localize("admin.nav.apis")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/identity-providers"
                               aria-current="${"identity-providers".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "link-2")
                                <span>${localizer.localize("admin.nav.identityProviders")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/forward-auth"
                               aria-current="${"forward-auth".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "lock")
                                <span>${localizer.localize("admin.nav.forwardAuth")}</span>
                            </a>
                        </li>
                    </ul>
                </div>
            @endif

            @if(showSecurityGroup)
                <div role="group"
                     data-sidebar-group="security"
                     data-group-active="${isSecurityActive ? "true" : "false"}"
                     data-default-collapsed="true"
                     aria-labelledby="admin-nav-security">
                    <button type="button"
                            id="admin-nav-security"
                            class="sidebar-group-toggle"
                            data-sidebar-group-toggle="security"
                            data-keep-mobile-sidebar-open="true"
                            aria-expanded="${isSecurityActive ? "true" : "false"}"
                            aria-controls="admin-nav-list-security">
                        <span>${localizer.localize("admin.nav.section.security")}</span>
                        @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 sidebar-group-chevron")
                    </button>
                    <ul id="admin-nav-list-security"
                        class="${isSecurityActive ? null : "hidden"}"
                        hidden="${!isSecurityActive}">
                        <li>
                            <a href="/admin/realms/${realmName}/mfa"
                               aria-current="${"mfa".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "shield")
                                <span>${localizer.localize("admin.nav.mfa")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/attack-protection"
                               aria-current="${"attack-protection".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "shield-alert")
                                <span>${localizer.localize("admin.nav.attackProtection")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/access-rules"
                               aria-current="${"access-rules".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "shield-ban")
                                <span>${localizer.localize("admin.nav.accessRules")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/keys"
                               aria-current="${"keys".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "keys")
                                <span>${localizer.localize("admin.nav.signingKeys")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/sessions"
                               aria-current="${"sessions".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "monitor")
                                <span>${localizer.localize("admin.nav.sessions")}</span>
                            </a>
                        </li>
                    </ul>
                </div>
            @endif

            @if(showMonitoringGroup)
                <div role="group"
                     data-sidebar-group="monitoring"
                     data-group-active="${isMonitoringActive ? "true" : "false"}"
                     data-default-collapsed="true"
                     aria-labelledby="admin-nav-monitoring">
                    <button type="button"
                            id="admin-nav-monitoring"
                            class="sidebar-group-toggle"
                            data-sidebar-group-toggle="monitoring"
                            data-keep-mobile-sidebar-open="true"
                            aria-expanded="${isMonitoringActive ? "true" : "false"}"
                            aria-controls="admin-nav-list-monitoring">
                        <span>${localizer.localize("admin.nav.section.monitoring")}</span>
                        @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 sidebar-group-chevron")
                    </button>
                    <ul id="admin-nav-list-monitoring"
                        class="${isMonitoringActive ? null : "hidden"}"
                        hidden="${!isMonitoringActive}">
                        <li>
                            <a href="/admin/realms/${realmName}/security-center"
                               aria-current="${"security-center".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "shield-check")
                                <span>${localizer.localize("admin.nav.securityCenter")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/audit-logs"
                               aria-current="${"audit-logs".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "activity")
                                <span>${localizer.localize("admin.nav.auditLogs")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/webhooks"
                               aria-current="${"webhooks".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "webhook")
                                <span>${localizer.localize("admin.nav.webhooks")}</span>
                            </a>
                        </li>
                    </ul>
                </div>
            @endif

            @if(showConfigurationGroup)
                <div role="group"
                     data-sidebar-group="configuration"
                     data-group-active="${isConfigurationActive ? "true" : "false"}"
                     data-default-collapsed="true"
                     aria-labelledby="admin-nav-configuration">
                    <button type="button"
                            id="admin-nav-configuration"
                            class="sidebar-group-toggle"
                            data-sidebar-group-toggle="configuration"
                            data-keep-mobile-sidebar-open="true"
                            aria-expanded="${isConfigurationActive ? "true" : "false"}"
                            aria-controls="admin-nav-list-configuration">
                        <span>${localizer.localize("admin.nav.section.configuration")}</span>
                        @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 sidebar-group-chevron")
                    </button>
                    <ul id="admin-nav-list-configuration"
                        class="${isConfigurationActive ? null : "hidden"}"
                        hidden="${!isConfigurationActive}">
                        <li>
                            <a href="/admin/realms/${realmName}"
                               aria-current="${"realm-settings".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "settings")
                                <span>${localizer.localize("admin.nav.settings")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/email"
                               aria-current="${"email".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "mail")
                                <span>${localizer.localize("admin.nav.mail")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/email-templates"
                               aria-current="${"email-templates".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "file-text")
                                <span>${localizer.localize("admin.nav.emailTemplates")}</span>
                            </a>
                        </li>
                        <li>
                            <a href="/admin/realms/${realmName}/branding"
                               aria-current="${"branding".equals(nav) ? "page" : null}">
                                @template.tag.icon(name = "palette")
                                <span>${localizer.localize("admin.nav.branding")}</span>
                            </a>
                        </li>
                        @if(showDelegatedAdmins)
                            <li>
                                <a href="/admin/realms/${realmName}/delegated-admins"
                                   aria-current="${"delegated-admins".equals(nav) ? "page" : null}">
                                    @template.tag.icon(name = "user-check")
                                    <span>${localizer.localize("admin.nav.delegatedAdmins")}</span>
                                </a>
                            </li>
                        @endif
                    </ul>
                </div>
            @endif
        </section>

        @if(showGlobalSection)
            <footer class="sidebar-global-footer" data-sidebar-section="global">
                <div role="group" aria-labelledby="admin-nav-platform">
                    <h3 id="admin-nav-platform">${localizer.localize("admin.nav.section.platform")}</h3>
                    <ul>
                        @if(showGlobalRealms)
                            <li>
                                <a href="/admin/realms"
                                   aria-current="${"realms".equals(nav) ? "page" : null}">
                                    @template.tag.icon(name = "globe")
                                    <span>${localizer.localize("admin.nav.realms")}</span>
                                </a>
                            </li>
                        @endif
                    </ul>
                </div>
            </footer>
        @endif
    </nav>
</aside>
