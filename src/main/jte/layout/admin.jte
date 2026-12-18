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
        <meta name="htmx-config" content='{"responseHandling":[{"code":"204","swap":false},{"code":"[23]..","swap":true},{"code":"409","swap":true},{"code":"422","swap":true},{"code":"[45]..","swap":false,"error":true}]}'>
        <script src="/js/htmx.min.js" defer></script>
        <script src="/js/basecoat.min.js" defer></script>
        <script src="/js/sidebar.min.js" defer></script>
    `,
    content = @`
        <aside id="sidebar" class="sidebar w-64 border-r bg-background" data-side="left" aria-hidden="false">
            <nav aria-label="${localizer.text("admin.nav.label")}">
                <header class="border-b px-4 py-3 space-y-3">
                    <a href="/admin" class="flex items-center gap-2 font-semibold tracking-tight text-foreground">
                        @template.tag.icon(name = "logo", className = "size-5 shrink-0")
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
                                <a href="/admin?realm=${layout.activeRealm().name()}"
                                   class="flex items-center gap-2.5"
                                   aria-current="${"overview".equals(layout.activeNav()) ? "page" : null}">
                                    @template.tag.icon(name = "overview")
                                    <span>${localizer.localize("admin.nav.overview")}</span>
                                </a>
                            </li>
                            <li>
                                <a href="/admin/realms"
                                   class="flex items-center gap-2.5"
                                   aria-current="${"realms".equals(layout.activeNav()) ? "page" : null}">
                                    @template.tag.icon(name = "realms")
                                    <span>${localizer.localize("admin.nav.realms")}</span>
                                </a>
                            </li>
                        </ul>
                    </div>
                    <div role="group" aria-labelledby="admin-nav-realm">
                        <h3 id="admin-nav-realm">${localizer.localize("admin.nav.section.realm")}</h3>
                        <ul>
                            <li>
                                <a href="/admin/realms/${layout.activeRealm().name()}/users"
                                   class="flex items-center gap-2.5"
                                   aria-current="${"users".equals(layout.activeNav()) ? "page" : null}">
                                    @template.tag.icon(name = "users")
                                    <span>${localizer.localize("admin.nav.users")}</span>
                                </a>
                            </li>
                            <li>
                                <a href="/admin/realms/${layout.activeRealm().name()}/clients"
                                   class="flex items-center gap-2.5"
                                   aria-current="${"clients".equals(layout.activeNav()) ? "page" : null}">
                                    @template.tag.icon(name = "clients")
                                    <span>${localizer.localize("admin.nav.clients")}</span>
                                </a>
                            </li>
                            <li>
                                <a href="/admin/realms/${layout.activeRealm().name()}/keys"
                                   class="flex items-center gap-2.5"
                                   aria-current="${"keys".equals(layout.activeNav()) ? "page" : null}">
                                    @template.tag.icon(name = "keys")
                                    <span>${localizer.localize("admin.nav.keys")}</span>
                                </a>
                            </li>
                        </ul>
                    </div>
                </section>
            </nav>
        </aside>
        <main class="min-h-screen flex flex-col bg-background"
              hx-headers='{"${layout.csrfHeaderName()}": "${layout.csrfToken()}"}'>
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
                        @template.tag.icon(name = "panel-left")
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
