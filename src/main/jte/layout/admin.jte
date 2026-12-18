@import gg.jte.Content
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param String pageTitle
@param Content content

@template.layout.main(
    title = localizer.text("admin.pageTitle", pageTitle),
    head = @`
        <script src="/js/htmx.min.js" defer></script>
        <script src="/js/basecoat.min.js" defer></script>
        <script src="/js/sidebar.min.js" defer></script>
    `,
    content = @`
        <aside id="sidebar" class="sidebar w-64 border-r bg-background" data-side="left" aria-hidden="false">
            <nav aria-label="${localizer.text("admin.nav.label")}">
                <header class="border-b px-4 py-3 space-y-3">
                    <a href="/admin" class="flex items-center gap-2 font-semibold tracking-tight text-foreground">
                        <span>${localizer.localize("app.name")}</span>
                        <span class="text-xs font-normal text-muted-foreground">${localizer.localize("admin.title")}</span>
                    </a>
                    <form method="get" action="/admin" class="space-y-1.5">
                        <label for="active-realm-select" class="text-xs font-medium text-muted-foreground">
                            ${localizer.localize("admin.realmSelector.label")}
                        </label>
                        <select id="active-realm-select" name="realm" class="select w-full" onchange="this.form.submit()">
                            @for(Realm realm : layout.realms())
                                <option value="${realm.name()}" selected="${realm.name().equals(layout.activeRealm().name())}">
                                    ${realm.displayName() != null ? realm.displayName() : realm.name()} (${realm.name()})
                                </option>
                            @endfor
                        </select>
                    </form>
                </header>
                <section>
                    <div role="group" aria-labelledby="admin-nav-management">
                        <h3 id="admin-nav-management">${localizer.localize("admin.nav.section.management")}</h3>
                        <ul>
                            <li>
                                <a href="/admin?realm=${layout.activeRealm().name()}" aria-current="${"overview".equals(layout.activeNav()) ? "page" : null}">
                                    <span>${localizer.localize("admin.nav.overview")}</span>
                                </a>
                            </li>
                            <li>
                                <a href="/admin/realms" aria-current="${"realms".equals(layout.activeNav()) ? "page" : null}">
                                    <span>${localizer.localize("admin.nav.realms")}</span>
                                </a>
                            </li>
                        </ul>
                    </div>
                    <div role="group" aria-labelledby="admin-nav-realm">
                        <h3 id="admin-nav-realm">${localizer.localize("admin.nav.section.realm")}</h3>
                        <ul>
                            <li>
                                <a href="/admin/realms/${layout.activeRealm().name()}/users" aria-current="${"users".equals(layout.activeNav()) ? "page" : null}">
                                    <span>${localizer.localize("admin.nav.users")}</span>
                                </a>
                            </li>
                            <li>
                                <a href="/admin/realms/${layout.activeRealm().name()}/clients" aria-current="${"clients".equals(layout.activeNav()) ? "page" : null}">
                                    <span>${localizer.localize("admin.nav.clients")}</span>
                                </a>
                            </li>
                            <li>
                                <a href="/admin/realms/${layout.activeRealm().name()}/keys" aria-current="${"keys".equals(layout.activeNav()) ? "page" : null}">
                                    <span>${localizer.localize("admin.nav.keys")}</span>
                                </a>
                            </li>
                        </ul>
                    </div>
                </section>
            </nav>
        </aside>
        <main class="min-h-screen flex flex-col bg-background">
            <header class="h-14 border-b px-6 flex items-center justify-between gap-4 bg-background">
                <div class="flex items-center gap-3">
                    <button type="button"
                            class="btn"
                            data-variant="ghost"
                            data-size="icon-sm"
                            aria-controls="sidebar"
                            aria-expanded="true"
                            aria-label="${localizer.text("admin.header.toggleSidebar")}"
                            onclick="document.getElementById('sidebar').toggle()">
                        <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                            <rect width="18" height="18" x="3" y="3" rx="2"></rect>
                            <path d="M9 3v18"></path>
                        </svg>
                    </button>
                    <span class="font-mono text-xs text-muted-foreground">${layout.activeRealm().name()}</span>
                </div>
                <div class="flex items-center gap-3">
                    <span class="text-sm font-medium text-foreground">${layout.username()}</span>
                    <form method="post" action="/realms/${layout.logoutRealmName()}/logout">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.header.signOut")}</button>
                    </form>
                </div>
            </header>
            <div id="main-content" class="w-full max-w-6xl mx-auto px-6 py-6 flex-1">
                ${content}
            </div>
        </main>
    `
)
