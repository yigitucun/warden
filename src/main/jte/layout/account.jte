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
@param boolean canAccessAdminConsole = false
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
                    <div class="flex items-center gap-2.5 min-w-0">
                        @if(canAccessAdminConsole)
                            <a href="/admin?realm=${realmName}"
                               hx-boost="false"
                               class="btn shrink-0 whitespace-nowrap"
                               data-variant="ghost">
                                @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                                <span>${localizer.localize("account.header.adminConsole")}</span>
                            </a>
                        @endif
                        <button type="button"
                                class="btn shrink-0"
                                data-variant="ghost"
                                data-size="icon-sm"
                                data-theme-toggle="true"
                                aria-label="${localizer.text("admin.header.toggleTheme")}"
                                title="${localizer.text("admin.header.toggleTheme")}">
                            @template.tag.icon(name = "sun", className = "size-4 shrink-0 hidden dark:block")
                            @template.tag.icon(name = "moon", className = "size-4 shrink-0 block dark:hidden")
                            <span class="sr-only">${localizer.localize("admin.header.toggleTheme")}</span>
                        </button>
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
                ${content}
            </main>
        </div>
        @template.components.confirm_dialog(localizer = localizer)
    `
)
