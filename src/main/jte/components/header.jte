@import com.yigitucun.warden.admin.web.AdminBreadcrumbItem
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout

!{
    String realmName = layout.activeRealm().name();
    String realmLabel = layout.activeRealm().displayName() != null ? layout.activeRealm().displayName() : realmName;
    String currentLang = localizer != null ? localizer.languageCode() : "en";
    String currentNavLabelKey = layout.activeNavLabelKey();
    boolean hasBreadcrumbs = layout.breadcrumbs() != null && !layout.breadcrumbs().isEmpty();
}

<header class="relative z-10 h-14 shrink-0 border-b px-3 sm:px-6 flex items-center gap-1.5 sm:gap-3 bg-background">
    <!-- Left: Sidebar toggle + divider + Realm Switcher + page title -->
    <div class="flex items-center gap-1.5 sm:gap-2 min-w-0 flex-1 md:flex-initial">
        <button type="button"
                class="btn shrink-0"
                data-variant="ghost"
                data-size="icon-sm"
                aria-controls="sidebar"
                aria-expanded="true"
                aria-label="${localizer.text("admin.header.toggleSidebar")}"
                data-sidebar-toggle="true">
            @template.tag.icon(name = "panel-left")
        </button>

        <div class="h-4 w-px bg-border shrink-0" aria-hidden="true"></div>

        <div id="active-realm-select" class="popover min-w-0 max-w-[12rem] sm:max-w-[14rem]">
            <button type="button"
                    id="active-realm-select-trigger"
                    class="btn h-8 px-2 font-medium text-foreground max-w-full min-w-0"
                    data-variant="ghost"
                    aria-expanded="false"
                    aria-controls="active-realm-select-popover"
                    aria-label="${localizer.text("admin.header.realmSwitcher.label")}">
                <span class="truncate text-sm">${realmLabel}</span>
                @template.tag.icon(name = "chevron-down", className = "size-3.5 shrink-0 text-muted-foreground")
            </button>
            <div id="active-realm-select-popover"
                 data-popover
                 data-align="start"
                 aria-hidden="true"
                 class="w-64 rounded-lg border border-border bg-popover text-popover-foreground shadow-md p-1.5 space-y-1.5">
                <div class="px-0.5 pt-0.5">
                    <label for="active-realm-search" class="sr-only">${localizer.localize("admin.realmSelector.searchPlaceholder")}</label>
                    <div class="input-group h-8 w-full">
                        <input id="active-realm-search"
                               type="search"
                               name="q"
                               autocomplete="off"
                               autofocus
                               placeholder="${localizer.text("admin.realmSelector.searchPlaceholder")}"
                               hx-get="/admin/realms/search?active=${realmName}&limit=20"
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
                        activeRealmName = realmName,
                        hasMoreRealms = layout.hasMoreRealms()
                    )
                </div>
                @if(layout.canManageRealms())
                    <div class="border-t border-border pt-1.5 mt-1 space-y-0.5">
                        <a href="/admin/realms"
                           aria-current="${"realms".equals(layout.activeNav()) ? "page" : null}"
                           class="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-xs font-medium text-muted-foreground hover:bg-accent hover:text-foreground transition-colors">
                            @template.tag.icon(name = "globe", className = "size-3.5 shrink-0")
                            <span>${localizer.localize("admin.nav.manageRealms")}</span>
                        </a>
                    </div>
                @endif
            </div>
        </div>

        <nav aria-label="Breadcrumb" class="hidden sm:flex items-center min-w-0 overflow-hidden text-sm">
            <ol class="flex items-center gap-1.5 flex-nowrap overflow-hidden min-w-0">
                @if(hasBreadcrumbs)
                    @for(int i = 0; i < layout.breadcrumbs().size(); i++)
                        !{AdminBreadcrumbItem crumb = layout.breadcrumbs().get(i);}
                        !{boolean isLast = (i == layout.breadcrumbs().size() - 1);}
                        <li aria-hidden="true" class="shrink-0 text-muted-foreground/50">/</li>
                        <li class="min-w-0">
                            @if(isLast)
                                <span class="font-medium text-foreground truncate block" aria-current="page">
                                    ${localizer.localize(crumb.labelKey())}
                                </span>
                            @elseif(crumb.href() != null && !crumb.href().isBlank())
                                <a href="${crumb.href()}" class="text-muted-foreground hover:text-foreground truncate block transition-colors">
                                    ${localizer.localize(crumb.labelKey())}
                                </a>
                            @else
                                <span class="text-muted-foreground truncate block">
                                    ${localizer.localize(crumb.labelKey())}
                                </span>
                            @endif
                        </li>
                    @endfor
                @else
                    <li aria-hidden="true" class="shrink-0 text-muted-foreground/50">/</li>
                    <li class="min-w-0">
                        <span class="font-medium text-foreground truncate block" aria-current="page">
                            ${localizer.localize(currentNavLabelKey)}
                        </span>
                    </li>
                @endif
            </ol>
        </nav>
    </div>

    <!-- Center: Command palette trigger -->
    <div class="hidden md:flex flex-1 justify-center px-2 min-w-0">
        <button type="button"
                id="warden-command-trigger"
                data-command-open="true"
                aria-haspopup="dialog"
                aria-controls="warden-command-dialog"
                aria-label="${localizer.text("admin.header.command.ariaLabel")}"
                class="flex h-8 w-full max-w-sm items-center justify-between gap-2 rounded-md border border-input bg-muted/40 px-2.5 text-xs text-muted-foreground hover:bg-muted/80 hover:text-foreground transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
            <span class="flex items-center gap-2 min-w-0">
                @template.tag.icon(name = "search", className = "size-3.5 shrink-0")
                <span class="truncate">${localizer.localize("admin.header.command.trigger")}</span>
            </span>
            <kbd data-command-shortcut class="inline-flex h-5 shrink-0 items-center rounded border border-border bg-background px-1.5 font-mono text-[10px] font-medium text-muted-foreground">⌘K</kbd>
        </button>
    </div>

    <!-- Right: Quick create, Discovery popover, Avatar dropdown -->
    <div class="ml-auto flex items-center gap-1 shrink-0">
        <button type="button"
                data-command-open="true"
                aria-haspopup="dialog"
                aria-controls="warden-command-dialog"
                aria-label="${localizer.text("admin.header.command.ariaLabel")}"
                class="btn md:hidden shrink-0"
                data-variant="ghost"
                data-size="icon-sm">
            @template.tag.icon(name = "search")
        </button>

        <!-- Quick Create (+) -->
        <div id="quick-create-menu" class="dropdown-menu">
            <button type="button"
                    id="quick-create-trigger"
                    class="btn shrink-0"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-haspopup="menu"
                    aria-expanded="false"
                    aria-controls="quick-create-list"
                    aria-label="${localizer.text("admin.header.quickCreate.label")}"
                    title="${localizer.text("admin.header.quickCreate.label")}">
                @template.tag.icon(name = "plus")
            </button>
            <div data-popover data-align="end" aria-hidden="true" class="w-48">
                <div role="menu" id="quick-create-list" aria-labelledby="quick-create-trigger">
                    <a href="/admin/realms/${realmName}/users/new" role="menuitem">
                        @template.tag.icon(name = "user-plus", className = "size-4 shrink-0 text-muted-foreground")
                        <span>${localizer.localize("admin.header.quickCreate.newUser")}</span>
                    </a>
                    <a href="/admin/realms/${realmName}/clients/new" role="menuitem">
                        @template.tag.icon(name = "clients", className = "size-4 shrink-0 text-muted-foreground")
                        <span>${localizer.localize("admin.header.quickCreate.newClient")}</span>
                    </a>
                    <a href="/admin/realms/${realmName}/organizations/new" role="menuitem">
                        @template.tag.icon(name = "building-2", className = "size-4 shrink-0 text-muted-foreground")
                        <span>${localizer.localize("admin.header.quickCreate.newOrganization")}</span>
                    </a>
                    @if(layout.canManageRealms())
                        <hr role="separator" />
                        <a href="/admin/realms/new" role="menuitem">
                            @template.tag.icon(name = "globe", className = "size-4 shrink-0 text-muted-foreground")
                            <span>${localizer.localize("admin.header.quickCreate.newRealm")}</span>
                        </a>
                    @endif
                </div>
            </div>
        </div>

        <!-- Developer / Discovery Popover (?) -->
        <div id="discovery-popover" class="popover hidden sm:inline-flex">
            <button type="button"
                    id="discovery-popover-trigger"
                    class="btn shrink-0"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-expanded="false"
                    aria-controls="discovery-popover-panel"
                    aria-label="${localizer.text("admin.header.discovery.label")}"
                    title="${localizer.text("admin.header.discovery.label")}">
                @template.tag.icon(name = "circle-help")
            </button>
            <div id="discovery-popover-panel"
                 data-popover
                 data-align="end"
                 aria-hidden="true"
                 class="w-[26rem] max-w-[calc(100vw-1.5rem)] rounded-lg border border-border bg-popover text-popover-foreground shadow-md p-3.5 space-y-3">
                <div class="space-y-0.5">
                    <h3 class="text-xs font-semibold text-foreground">${localizer.localize("admin.header.discovery.title")}</h3>
                    <p class="text-[11px] text-muted-foreground">${localizer.localize("admin.header.discovery.description")}</p>
                </div>
                <div class="space-y-2.5">
                    <div class="space-y-1">
                        <span class="block text-[11px] font-medium text-muted-foreground">${localizer.localize("admin.header.discovery.discoveryUrl")}</span>
                        <div class="flex items-center gap-1 rounded-md border border-border bg-muted/40 pl-2.5 pr-1 py-1">
                            <code class="min-w-0 flex-1 truncate font-mono text-[11px] text-foreground" title="${layout.discoveryUrl()}">${layout.discoveryUrl()}</code>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-xs"
                                    data-copy-value="${layout.discoveryUrl()}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.header.discovery.discoveryUrl")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy", className = "size-3.5 shrink-0")
                            </button>
                        </div>
                    </div>
                    <div class="space-y-1">
                        <span class="block text-[11px] font-medium text-muted-foreground">${localizer.localize("admin.header.discovery.jwksUrl")}</span>
                        <div class="flex items-center gap-1 rounded-md border border-border bg-muted/40 pl-2.5 pr-1 py-1">
                            <code class="min-w-0 flex-1 truncate font-mono text-[11px] text-foreground" title="${layout.jwksUrl()}">${layout.jwksUrl()}</code>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-xs"
                                    data-copy-value="${layout.jwksUrl()}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.header.discovery.jwksUrl")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy", className = "size-3.5 shrink-0")
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Avatar Dropdown Menu (Basecoat dropdown-menu Avatar pattern) -->
        <div id="user-menu" class="dropdown-menu">
            <button type="button"
                    id="user-menu-trigger"
                    class="btn rounded-full p-0 shrink-0"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-haspopup="menu"
                    aria-expanded="false"
                    aria-controls="user-menu-menu"
                    aria-label="${localizer.text("admin.header.userMenu.label")}">
                <span class="inline-flex size-7 items-center justify-center rounded-full border border-border bg-muted text-[11px] font-semibold uppercase text-foreground select-none"
                      aria-hidden="true">${layout.userInitials()}</span>
            </button>
            <div data-popover data-align="end" aria-hidden="true" class="w-64">
                <div role="menu" id="user-menu-menu" aria-labelledby="user-menu-trigger">
                    <div class="px-2 py-2 space-y-0.5">
                        <p class="text-sm font-medium text-foreground truncate">${layout.userDisplayName()}</p>
                        @if(layout.userEmail() != null && !layout.userEmail().isBlank())
                            <p class="text-xs text-muted-foreground truncate font-mono">${layout.userEmail()}</p>
                        @else
                            <p class="text-xs text-muted-foreground truncate font-mono">${layout.username()}</p>
                        @endif
                    </div>
                    <hr role="separator" />
                    <a href="/realms/${layout.logoutRealmName()}/account"
                       role="menuitem"
                       hx-boost="false">
                        @template.tag.icon(name = "circle-user", className = "size-4 shrink-0 text-muted-foreground")
                        <span>${localizer.localize("account.title")}</span>
                    </a>
                    <hr role="separator" />
                    <div class="px-2 py-1.5 flex items-center justify-between gap-2">
                        <span class="text-xs text-muted-foreground flex items-center gap-1.5">
                            @template.tag.icon(name = "globe", className = "size-3.5 shrink-0")
                            <span>${localizer.localize("admin.header.userMenu.language")}</span>
                        </span>
                        <div class="inline-flex items-center rounded-md border border-border bg-muted/50 p-0.5">
                            <a href="?lang=en"
                               hx-boost="false"
                               data-locale-switch="en"
                               data-active="${"en".equals(currentLang) ? "true" : "false"}"
                               aria-current="${"en".equals(currentLang) ? "true" : null}"
                               class="rounded px-2 py-0.5 text-[11px] font-medium transition-colors ${"en".equals(currentLang) ? "bg-background text-foreground shadow-2xs" : "text-muted-foreground hover:text-foreground"}">
                                EN
                            </a>
                            <a href="?lang=tr"
                               hx-boost="false"
                               data-locale-switch="tr"
                               data-active="${"tr".equals(currentLang) ? "true" : "false"}"
                               aria-current="${"tr".equals(currentLang) ? "true" : null}"
                               class="rounded px-2 py-0.5 text-[11px] font-medium transition-colors ${"tr".equals(currentLang) ? "bg-background text-foreground shadow-2xs" : "text-muted-foreground hover:text-foreground"}">
                                TR
                            </a>
                        </div>
                    </div>
                    <div class="px-2 py-1.5 flex items-center justify-between gap-2">
                        <span class="text-xs text-muted-foreground flex items-center gap-1.5">
                            @template.tag.icon(name = "sun", className = "size-3.5 shrink-0 hidden dark:block")
                            @template.tag.icon(name = "moon", className = "size-3.5 shrink-0 block dark:hidden")
                            <span>${localizer.localize("admin.header.userMenu.theme")}</span>
                        </span>
                        <div class="inline-flex items-center rounded-md border border-border bg-muted/50 p-0.5">
                            <button type="button"
                                    data-theme-set="light"
                                    data-selected="false"
                                    aria-pressed="false"
                                    aria-label="${localizer.text("admin.header.userMenu.themeLight")}"
                                    title="${localizer.text("admin.header.userMenu.themeLight")}"
                                    class="rounded p-1 text-muted-foreground hover:text-foreground transition-colors data-[selected=true]:bg-background data-[selected=true]:text-foreground data-[selected=true]:shadow-2xs">
                                @template.tag.icon(name = "sun", className = "size-3.5 shrink-0")
                            </button>
                            <button type="button"
                                    data-theme-set="dark"
                                    data-selected="false"
                                    aria-pressed="false"
                                    aria-label="${localizer.text("admin.header.userMenu.themeDark")}"
                                    title="${localizer.text("admin.header.userMenu.themeDark")}"
                                    class="rounded p-1 text-muted-foreground hover:text-foreground transition-colors data-[selected=true]:bg-background data-[selected=true]:text-foreground data-[selected=true]:shadow-2xs">
                                @template.tag.icon(name = "moon", className = "size-3.5 shrink-0")
                            </button>
                            <button type="button"
                                    data-theme-set="system"
                                    data-selected="false"
                                    aria-pressed="false"
                                    aria-label="${localizer.text("admin.header.userMenu.themeSystem")}"
                                    title="${localizer.text("admin.header.userMenu.themeSystem")}"
                                    class="rounded p-1 text-muted-foreground hover:text-foreground transition-colors data-[selected=true]:bg-background data-[selected=true]:text-foreground data-[selected=true]:shadow-2xs">
                                @template.tag.icon(name = "laptop", className = "size-3.5 shrink-0")
                            </button>
                        </div>
                    </div>
                    <hr role="separator" />
                    <form method="post" action="/realms/${layout.logoutRealmName()}/logout" hx-boost="false" class="w-full">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <button type="submit"
                                role="menuitem"
                                data-variant="destructive"
                                class="w-full text-left">
                            @template.tag.icon(name = "log-out", className = "size-4 shrink-0")
                            <span>${localizer.localize("admin.header.signOut")}</span>
                        </button>
                    </form>
                </div>
            </div>
        </div>
    </div>
</header>
