@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout

<aside id="sidebar" class="sidebar" data-side="left" aria-hidden="false" hx-boost="true">
    <nav aria-label="${localizer.text("admin.nav.label")}" class="w-64 border-r bg-sidebar">
        <header class="h-14 shrink-0 border-b px-4 flex flex-row items-center">
            <a href="/admin" class="flex items-center gap-2 font-semibold tracking-tight text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-md">
                @template.tag.icon(name = "logo", className = "size-5 shrink-0")
                <span>${localizer.localize("app.name")}</span>
                <span class="text-xs font-normal text-muted-foreground">${localizer.localize("admin.title")}</span>
            </a>
        </header>
        <div class="shrink-0 border-b px-3 py-2.5">
            <form id="active-realm-form" method="get" action="/admin" class="space-y-1">
                <label for="active-realm-select-trigger" class="text-[11px] font-medium text-muted-foreground">
                    ${localizer.localize("admin.realmSelector.label")}
                </label>
                <div id="active-realm-select" class="select w-full" data-realm-selector data-keep-mobile-sidebar-open>
                    <button type="button"
                            id="active-realm-select-trigger"
                            class="btn w-full justify-between bg-background font-normal"
                            data-variant="outline"
                            aria-haspopup="listbox"
                            aria-expanded="false"
                            aria-controls="active-realm-select-listbox">
                        <span class="truncate">
                            ${layout.activeRealm().displayName() != null ? layout.activeRealm().displayName() : layout.activeRealm().name()} (${layout.activeRealm().name()})
                        </span>
                        @template.tag.icon(name = "chevron-down", className = "size-4 shrink-0 text-muted-foreground")
                    </button>
                    <div id="active-realm-select-popover" data-popover data-side="bottom" aria-hidden="true">
                        <div role="listbox"
                             id="active-realm-select-listbox"
                             aria-orientation="vertical"
                             aria-labelledby="active-realm-select-trigger">
                            @for(Realm realm : layout.realms())
                                <div role="option"
                                     data-value="${realm.name()}"
                                     aria-selected="${realm.name().equals(layout.activeRealm().name()) ? "true" : null}">
                                    ${realm.displayName() != null ? realm.displayName() : realm.name()} (${realm.name()})
                                </div>
                            @endfor
                        </div>
                    </div>
                    <input type="hidden" name="realm" value="${layout.activeRealm().name()}">
                </div>
            </form>
        </div>
        <section class="sidebar-compact">
            <div role="group" aria-labelledby="admin-nav-management">
                <h3 id="admin-nav-management">${localizer.localize("admin.nav.section.management")}</h3>
                <ul>
                    <li>
                        <a href="/admin?realm=${layout.activeRealm().name()}"
                           aria-current="${"overview".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "overview")
                            <span>${localizer.localize("admin.nav.overview")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms"
                           aria-current="${"realms".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "realms")
                            <span>${localizer.localize("admin.nav.realms")}</span>
                        </a>
                    </li>
                </ul>
            </div>
            <div role="group" aria-labelledby="admin-nav-identity">
                <h3 id="admin-nav-identity">${localizer.localize("admin.nav.section.identity")}</h3>
                <ul>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/users"
                           aria-current="${"users".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "users")
                            <span>${localizer.localize("admin.nav.users")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/groups"
                           aria-current="${"groups".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "groups")
                            <span>${localizer.localize("admin.nav.groups")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/roles"
                           aria-current="${"roles".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "shield")
                            <span>${localizer.localize("admin.nav.roles")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/clients"
                           aria-current="${"clients".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "clients")
                            <span>${localizer.localize("admin.nav.clients")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/identity-providers"
                           aria-current="${"identity-providers".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "link-2")
                            <span>${localizer.localize("admin.nav.identityProviders")}</span>
                        </a>
                    </li>
                </ul>
            </div>
            <div role="group" aria-labelledby="admin-nav-configuration">
                <h3 id="admin-nav-configuration">${localizer.localize("admin.nav.section.configuration")}</h3>
                <ul>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/keys"
                           aria-current="${"keys".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "keys")
                            <span>${localizer.localize("admin.nav.keys")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/email"
                           aria-current="${"email".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "mail")
                            <span>${localizer.localize("admin.nav.email")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/branding"
                           aria-current="${"branding".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "palette")
                            <span>${localizer.localize("admin.nav.branding")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/forward-auth"
                           aria-current="${"forward-auth".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "lock")
                            <span>${localizer.localize("admin.nav.forwardAuth")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/webhooks"
                           aria-current="${"webhooks".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "webhook")
                            <span>${localizer.localize("admin.nav.webhooks")}</span>
                        </a>
                    </li>
                </ul>
            </div>
            <div role="group" aria-labelledby="admin-nav-monitoring">
                <h3 id="admin-nav-monitoring">${localizer.localize("admin.nav.section.monitoring")}</h3>
                <ul>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/sessions"
                           aria-current="${"sessions".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "monitor")
                            <span>${localizer.localize("admin.nav.sessions")}</span>
                        </a>
                    </li>
                    <li>
                        <a href="/admin/realms/${layout.activeRealm().name()}/audit-logs"
                           aria-current="${"audit-logs".equals(layout.activeNav()) ? "page" : null}">
                            @template.tag.icon(name = "activity")
                            <span>${localizer.localize("admin.nav.auditLogs")}</span>
                        </a>
                    </li>
                </ul>
            </div>
        </section>
        <footer class="border-t p-2">
            <div id="user-menu" class="dropdown-menu w-full">
                <button type="button"
                        id="user-menu-trigger"
                        aria-haspopup="menu"
                        aria-controls="user-menu-menu"
                        aria-expanded="false"
                        class="btn w-full justify-between px-2 font-normal"
                        data-variant="ghost">
                    <span class="flex items-center gap-2 min-w-0">
                        <span class="flex size-6 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-semibold uppercase text-foreground" aria-hidden="true">
                            ${layout.username() != null && !layout.username().isEmpty() ? layout.username().substring(0, 1) : "?"}
                        </span>
                        <span class="text-sm font-medium text-foreground truncate">${layout.username()}</span>
                    </span>
                    @template.tag.icon(name = "chevron-down", className = "size-4 shrink-0 text-muted-foreground rotate-180")
                </button>
                <div id="user-menu-popover" data-popover data-side="top" aria-hidden="true" class="w-full min-w-[12rem]">
                    <div role="menu" id="user-menu-menu" aria-labelledby="user-menu-trigger">
                        <a href="/realms/${layout.logoutRealmName()}/account" role="menuitem" hx-boost="false">
                            @template.tag.icon(name = "circle-user", className = "size-4 shrink-0")
                            <span>${localizer.localize("admin.header.myAccount")}</span>
                        </a>
                        <a href="/realms/${layout.logoutRealmName()}/account/security" role="menuitem" hx-boost="false">
                            @template.tag.icon(name = "shield", className = "size-4 shrink-0")
                            <span>${localizer.localize("admin.header.accountSecurity")}</span>
                        </a>
                        <hr role="separator" />
                        <form method="post" action="/realms/${layout.logoutRealmName()}/logout" hx-boost="false" class="w-full">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                                @template.tag.icon(name = "log-out", className = "size-4 shrink-0")
                                <span>${localizer.localize("admin.header.signOut")}</span>
                            </button>
                        </form>
                    </div>
                </div>
            </div>
        </footer>
    </nav>
</aside>
