@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout

!{
    String nav = layout.activeNav() != null ? layout.activeNav() : "";
    boolean isIdentityActive = "users".equals(nav) || "invitations".equals(nav) || "groups".equals(nav) || "organizations".equals(nav) || "roles".equals(nav)
            || "clients".equals(nav) || "apis".equals(nav) || "identity-providers".equals(nav);
    boolean isSecurityActive = "mfa".equals(nav) || "security-center".equals(nav) || "attack-protection".equals(nav);
    boolean isConfigurationActive = "keys".equals(nav) || "email".equals(nav) || "email-templates".equals(nav)
            || "branding".equals(nav) || "forward-auth".equals(nav) || "webhooks".equals(nav);
    boolean isMonitoringActive = "sessions".equals(nav) || "audit-logs".equals(nav);
}

<aside id="sidebar" class="sidebar" data-side="left" aria-hidden="false" hx-boost="true">
    <nav aria-label="${localizer.text("admin.nav.label")}" class="w-64 border-r bg-sidebar flex flex-col h-full">
        <header class="h-14 shrink-0 border-b px-4 flex flex-row items-center">
            <a href="/admin" class="flex items-center gap-2 font-semibold tracking-tight text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-md">
                @template.tag.icon(name = "logo", className = "size-5 shrink-0")
                <span>${localizer.localize("app.name")}</span>
                <span class="text-xs font-normal text-muted-foreground">${localizer.localize("admin.title")}</span>
            </a>
        </header>
        <div class="shrink-0 border-b px-3 py-2">
            <div class="space-y-1">
                <span class="block text-[11px] font-medium text-muted-foreground">
                    ${localizer.localize("admin.realmSelector.label")}
                </span>
                <details id="active-realm-select"
                         class="relative w-full"
                         data-sidebar-popover
                         data-keep-mobile-sidebar-open>
                    <summary id="active-realm-select-trigger"
                             class="btn w-full justify-between bg-background font-normal list-none cursor-pointer"
                             data-variant="outline"
                             aria-label="${localizer.text("admin.realmSelector.label")}">
                        <span class="truncate">
                            ${layout.activeRealm().displayName() != null ? layout.activeRealm().displayName() : layout.activeRealm().name()} (${layout.activeRealm().name()})
                        </span>
                        @template.tag.icon(name = "chevron-down", className = "size-4 shrink-0 text-muted-foreground")
                    </summary>
                    <div id="active-realm-select-popover"
                         class="absolute left-0 right-0 top-full z-50 mt-1.5 rounded-lg border bg-popover text-popover-foreground shadow-sm p-1.5 space-y-1.5">
                        <div class="px-1 pt-0.5">
                            <label for="active-realm-search" class="sr-only">${localizer.localize("admin.realmSelector.searchPlaceholder")}</label>
                            <div class="input-group h-8 w-full">
                                <input id="active-realm-search"
                                       type="search"
                                       name="q"
                                       autocomplete="off"
                                       placeholder="${localizer.text("admin.realmSelector.searchPlaceholder")}"
                                       hx-get="/admin/realms/search?active=${layout.activeRealm().name()}&limit=20"
                                       hx-trigger="input changed delay:250ms, search"
                                       hx-target="#active-realm-switcher-options"
                                       hx-indicator="#active-realm-search-spinner, #active-realm-switcher-options"
                                       hx-swap="innerHTML"
                                       hx-disinherit="hx-target hx-swap"
                                       class="text-xs">
                                <span id="active-realm-search-spinner"
                                      data-align="inline-end"
                                      class="warden-search-spinner text-muted-foreground"
                                      aria-hidden="true">
                                    @template.tag.icon(name = "loader-circle", className = "size-3.5 shrink-0 motion-safe:animate-spin")
                                </span>
                            </div>
                        </div>
                        <div id="active-realm-switcher-options" class="warden-search-target" aria-live="polite">
                            @template.pages.admin.realms.switcherOptions(
                                localizer = localizer,
                                realms = layout.realms(),
                                activeRealmName = layout.activeRealm().name(),
                                hasMoreRealms = layout.hasMoreRealms()
                            )
                        </div>
                        <div class="border-t border-border pt-1.5 mt-1 space-y-0.5">
                            <a href="/admin/realms"
                               hx-boost="true"
                               aria-current="${"realms".equals(nav) ? "page" : null}"
                               class="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-xs font-medium text-muted-foreground hover:bg-accent hover:text-foreground transition-colors">
                                @template.tag.icon(name = "realms", className = "size-3.5 shrink-0")
                                <span>${localizer.localize("admin.realmSelector.manageRealms")}</span>
                            </a>
                            <a href="/admin/realms/new"
                               hx-boost="true"
                               class="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-xs font-medium text-muted-foreground hover:bg-accent hover:text-foreground transition-colors">
                                @template.tag.icon(name = "plus", className = "size-3.5 shrink-0")
                                <span>${localizer.localize("admin.realmSelector.createRealm")}</span>
                            </a>
                        </div>
                    </div>
                </details>
            </div>
        </div>
        <section class="sidebar-compact min-h-0 flex-1 overflow-y-auto">
            <div role="group">
                <ul>
                    <li>
                        <a href="/admin?realm=${layout.activeRealm().name()}"
                           aria-current="${"overview".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "overview")
                            <span>${localizer.localize("admin.nav.overview")}</span>
                        </a>
                    </li>
                </ul>
            </div>
            <div role="group"
                 data-sidebar-group="identity"
                 data-group-active="${isIdentityActive ? "true" : "false"}"
                 aria-labelledby="admin-nav-identity">
                <button type="button"
                        id="admin-nav-identity"
                        class="sidebar-group-toggle"
                        data-sidebar-group-toggle="identity"
                        aria-expanded="true"
                        aria-controls="admin-nav-list-identity">
                    <span>${localizer.localize("admin.nav.section.identity")}</span>
                    @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 sidebar-group-chevron")
                </button>
                <ul id="admin-nav-list-identity">
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/users"
                           aria-current="${"users".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "users")
                            <span>${localizer.localize("admin.nav.users")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/invitations"
                           aria-current="${"invitations".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "send")
                            <span>${localizer.localize("admin.nav.invitations")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/groups"
                           aria-current="${"groups".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "groups")
                            <span>${localizer.localize("admin.nav.groups")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/organizations"
                           aria-current="${"organizations".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "building-2")
                            <span>${localizer.localize("admin.nav.organizations")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/roles"
                           aria-current="${"roles".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "shield")
                            <span>${localizer.localize("admin.nav.roles")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/clients"
                           aria-current="${"clients".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "clients")
                            <span>${localizer.localize("admin.nav.clients")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/apis"
                           aria-current="${"apis".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "server")
                            <span>${localizer.localize("admin.nav.apis")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/identity-providers"
                           aria-current="${"identity-providers".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "link-2")
                            <span>${localizer.localize("admin.nav.identityProviders")}</span>
                        </a>
                    </li>
                </ul>
            </div>
            <div role="group"
                 data-sidebar-group="security"
                 data-group-active="${isSecurityActive ? "true" : "false"}"
                 aria-labelledby="admin-nav-security">
                <button type="button"
                        id="admin-nav-security"
                        class="sidebar-group-toggle"
                        data-sidebar-group-toggle="security"
                        aria-expanded="true"
                        aria-controls="admin-nav-list-security">
                    <span>${localizer.localize("admin.nav.section.security")}</span>
                    @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 sidebar-group-chevron")
                </button>
                <ul id="admin-nav-list-security">
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/mfa"
                           aria-current="${"mfa".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "shield")
                            <span>${localizer.localize("admin.nav.mfa")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/security-center"
                           aria-current="${"security-center".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "shield-check")
                            <span>${localizer.localize("admin.nav.securityCenter")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/attack-protection"
                           aria-current="${"attack-protection".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "shield-alert")
                            <span>${localizer.localize("admin.nav.attackProtection")}</span>
                        </a>
                    </li>
                </ul>
            </div>
            <div role="group"
                 data-sidebar-group="configuration"
                 data-group-active="${isConfigurationActive ? "true" : "false"}"
                 aria-labelledby="admin-nav-configuration">
                <button type="button"
                        id="admin-nav-configuration"
                        class="sidebar-group-toggle"
                        data-sidebar-group-toggle="configuration"
                        aria-expanded="true"
                        aria-controls="admin-nav-list-configuration">
                    <span>${localizer.localize("admin.nav.section.configuration")}</span>
                    @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 sidebar-group-chevron")
                </button>
                <ul id="admin-nav-list-configuration">
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/keys"
                           aria-current="${"keys".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "keys")
                            <span>${localizer.localize("admin.nav.keys")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/email"
                           aria-current="${("email".equals(nav) || "email-templates".equals(nav)) ? "page" : null}">
                            @template.tag.icon(name = "mail")
                            <span>${localizer.localize("admin.nav.email")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/branding"
                           aria-current="${"branding".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "palette")
                            <span>${localizer.localize("admin.nav.branding")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/forward-auth"
                           aria-current="${"forward-auth".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "lock")
                            <span>${localizer.localize("admin.nav.forwardAuth")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/webhooks"
                           aria-current="${"webhooks".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "webhook")
                            <span>${localizer.localize("admin.nav.webhooks")}</span>
                        </a>
                    </li>
                </ul>
            </div>
            <div role="group"
                 data-sidebar-group="monitoring"
                 data-group-active="${isMonitoringActive ? "true" : "false"}"
                 aria-labelledby="admin-nav-monitoring">
                <button type="button"
                        id="admin-nav-monitoring"
                        class="sidebar-group-toggle"
                        data-sidebar-group-toggle="monitoring"
                        aria-expanded="true"
                        aria-controls="admin-nav-list-monitoring">
                    <span>${localizer.localize("admin.nav.section.monitoring")}</span>
                    @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 sidebar-group-chevron")
                </button>
                <ul id="admin-nav-list-monitoring">
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/sessions"
                           aria-current="${"sessions".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "monitor")
                            <span>${localizer.localize("admin.nav.sessions")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/audit-logs"
                           aria-current="${"audit-logs".equals(nav) ? "page" : null}">
                            @template.tag.icon(name = "activity")
                            <span>${localizer.localize("admin.nav.auditLogs")}</span>
                        </a>
                    </li>
                </ul>
            </div>
        </section>
        <footer class="shrink-0 border-t p-2">
            <details id="user-menu" class="relative w-full" data-sidebar-popover>
                <summary id="user-menu-trigger"
                         class="btn w-full justify-between px-2 font-normal list-none cursor-pointer"
                         data-variant="ghost">
                    <span class="flex items-center gap-2 min-w-0">
                        <span class="avatar" data-size="sm" aria-hidden="true">
                            <span class="font-semibold uppercase text-foreground">${layout.username() != null && !layout.username().isEmpty() ? layout.username().substring(0, 1) : "?"}</span>
                        </span>
                        <span class="text-sm font-medium text-foreground truncate">${layout.username()}</span>
                    </span>
                    @template.tag.icon(name = "chevron-down", className = "size-4 shrink-0 text-muted-foreground rotate-180")
                </summary>
                <div id="user-menu-popover"
                     class="absolute left-0 right-0 bottom-full z-50 mb-1.5 rounded-lg border bg-popover text-popover-foreground shadow-sm p-1 space-y-0.5 min-w-[12rem]">
                    <div role="menu" id="user-menu-menu" aria-labelledby="user-menu-trigger" class="space-y-0.5">
                        <a href="/realms/${layout.logoutRealmName()}/account"
                           role="menuitem"
                           hx-boost="false"
                           class="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-sm text-foreground hover:bg-accent">
                            @template.tag.icon(name = "circle-user", className = "size-4 shrink-0")
                            <span>${localizer.localize("admin.header.myAccount")}</span>
                        </a>
                        <a href="/realms/${layout.logoutRealmName()}/account/security"
                           role="menuitem"
                           hx-boost="false"
                           class="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-sm text-foreground hover:bg-accent">
                            @template.tag.icon(name = "shield", className = "size-4 shrink-0")
                            <span>${localizer.localize("admin.header.accountSecurity")}</span>
                        </a>
                        <hr role="separator" class="my-1 border-border" />
                        <form method="post" action="/realms/${layout.logoutRealmName()}/logout" hx-boost="false" class="w-full">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <button type="submit"
                                    role="menuitem"
                                    class="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-sm text-destructive hover:bg-accent text-left cursor-pointer">
                                @template.tag.icon(name = "log-out", className = "size-4 shrink-0")
                                <span>${localizer.localize("admin.header.signOut")}</span>
                            </button>
                        </form>
                    </div>
                </div>
            </details>
        </footer>
    </nav>
</aside>
