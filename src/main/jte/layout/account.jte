@import gg.jte.Content
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenAssets
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param User user
@param String pageTitle
@param String csrfHeaderName
@param String csrfParameterName
@param String csrfToken
@param boolean canAccessAdminConsole = false
@param String adminConsoleUrl = "/admin"
@param boolean includePasskeys = false
@param Content content

@template.layout.main(
    title = localizer.text("account.pageTitle", pageTitle, realmDisplayName),
    localizer = localizer,
    head = @`
        <meta name="_csrf" content="${csrfToken}">
        <meta name="_csrf_header" content="${csrfHeaderName}">
        <meta name="htmx-config" content='{"responseHandling":[{"code":"204","swap":false},{"code":"[23]..","swap":true},{"code":"409","swap":true},{"code":"422","swap":true},{"code":"[45]..","swap":false,"error":true}]}'>
        <script src="${WardenAssets.url("/js/htmx.min.js")}" defer></script>
        @if(includePasskeys)
            <script src="${WardenAssets.url("/js/passkeys.js")}" defer></script>
        @endif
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
                    <div class="flex items-center gap-2 shrink-0">
                        @if(canAccessAdminConsole)
                            <a href="${adminConsoleUrl}"
                               hx-boost="false"
                               class="btn shrink-0 whitespace-nowrap"
                               data-variant="ghost">
                                @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                                <span>${localizer.localize("account.header.adminConsole")}</span>
                            </a>
                        @endif
                        @template.tag.localeSwitcher(localizer = localizer)
                        <form method="post" action="/realms/${realmName}/logout" hx-boost="false" class="shrink-0">
                            <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                            <button type="submit" class="btn whitespace-nowrap" data-variant="outline">
                                @template.tag.icon(name = "log-out", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.header.signOut")}</span>
                            </button>
                        </form>
                    </div>
                </div>
            </header>

            <main class="flex-1 w-full min-w-0 max-w-4xl mx-auto px-6 py-6 space-y-6"
                  hx-boost="true"
                  data-csrf-header="${csrfHeaderName}"
                  data-csrf-token="${csrfToken}"
                  hx-headers='{"${csrfHeaderName}": "${csrfToken}"}'>
                ${content}
            </main>
        </div>
        @template.components.confirm_dialog(localizer = localizer)
    `
)
