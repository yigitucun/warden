@import gg.jte.Content
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param User user
@param String activeTab
@param String pageTitle
@param String csrfHeaderName
@param String csrfParameterName
@param String csrfToken
@param Content content

@template.layout.main(
    title = localizer.text("account.pageTitle", pageTitle, realmDisplayName),
    head = @`
        <meta name="htmx-config" content='{"responseHandling":[{"code":"204","swap":false},{"code":"[23]..","swap":true},{"code":"409","swap":true},{"code":"422","swap":true},{"code":"[45]..","swap":false,"error":true}]}'>
        <script src="/js/htmx.min.js" defer></script>
        <script src="/js/basecoat.min.js" defer></script>
        <script src="/js/admin.js" defer></script>
    `,
    content = @`
        <div class="min-h-screen flex flex-col bg-background">
            <header class="h-14 border-b bg-background">
                <div class="w-full max-w-4xl mx-auto h-full px-6 flex items-center justify-between gap-3">
                    <div class="flex items-center gap-2.5 min-w-0">
                        <a href="/realms/${realmName}/account"
                           class="flex items-center gap-2 text-foreground font-semibold tracking-tight shrink-0">
                            @template.tag.icon(name = "logo", className = "size-5 shrink-0")
                            <span>${localizer.localize("app.name")}</span>
                        </a>
                        <span class="badge font-mono truncate" data-variant="secondary">${realmName}</span>
                    </div>
                    <div class="flex items-center gap-3 min-w-0">
                        <span class="text-sm font-medium text-foreground truncate max-w-[10rem] sm:max-w-[16rem]">${user.username()}</span>
                        <form method="post" action="/realms/${realmName}/logout" hx-boost="false" class="shrink-0">
                            <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                            <button type="submit" class="btn whitespace-nowrap" data-variant="outline">${localizer.localize("admin.header.signOut")}</button>
                        </form>
                    </div>
                </div>
            </header>

            <main class="flex-1 w-full max-w-4xl mx-auto px-6 py-6 space-y-6"
                  hx-boost="true"
                  hx-headers='{"${csrfHeaderName}": "${csrfToken}"}'>
                <nav aria-label="${localizer.text("account.nav.label")}" class="flex flex-wrap items-center gap-1 border-b pb-3">
                    <a href="/realms/${realmName}/account"
                       class="btn"
                       data-variant="${"profile".equals(activeTab) ? "secondary" : "ghost"}"
                       aria-current="${"profile".equals(activeTab) ? "page" : null}">
                        @template.tag.icon(name = "users", dataIcon = "inline-start")
                        <span>${localizer.localize("account.nav.profile")}</span>
                    </a>
                    <a href="/realms/${realmName}/account/security"
                       class="btn"
                       data-variant="${"security".equals(activeTab) ? "secondary" : "ghost"}"
                       aria-current="${"security".equals(activeTab) ? "page" : null}">
                        @template.tag.icon(name = "lock", dataIcon = "inline-start")
                        <span>${localizer.localize("account.nav.security")}</span>
                    </a>
                    <a href="/realms/${realmName}/account/sessions"
                       class="btn"
                       data-variant="${"sessions".equals(activeTab) ? "secondary" : "ghost"}"
                       aria-current="${"sessions".equals(activeTab) ? "page" : null}">
                        @template.tag.icon(name = "monitor", dataIcon = "inline-start")
                        <span>${localizer.localize("account.nav.sessions")}</span>
                    </a>
                </nav>

                ${content}
            </main>
        </div>
        @template.components.confirm_dialog(localizer = localizer)
    `
)
