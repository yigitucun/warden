@import gg.jte.Content
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenAssets
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param String pageTitle
@param Content content
@param boolean includeSelect = false
@param boolean includeDropdownMenu = false
@param boolean includeCharts = false
@param boolean includeBrandingPreview = false
@param boolean includeBrandingHub = false
@param boolean includePasskeys = false
@param boolean wideContent = false

@template.layout.main(
    title = localizer.text("admin.pageTitle", pageTitle),
    localizer = localizer,
    head = @`
        <meta name="_csrf" content="${layout.csrfToken()}">
        <meta name="_csrf_header" content="${layout.csrfHeaderName()}">
        <meta name="htmx-config" content='{"responseHandling":[{"code":"204","swap":false},{"code":"[23]..","swap":true},{"code":"409","swap":true},{"code":"422","swap":true},{"code":"[45]..","swap":false,"error":true}]}'>
        <script src="${WardenAssets.url("/js/htmx.min.js")}" defer></script>
        <script src="${WardenAssets.url("/js/sidebar.min.js")}" defer></script>
        <script src="${WardenAssets.url("/js/popover.min.js")}" defer></script>
        <script src="${WardenAssets.url("/js/dropdown-menu.min.js")}" defer></script>
        <script src="${WardenAssets.url("/js/command.min.js")}" defer></script>
        @if(includeSelect)
            <script src="${WardenAssets.url("/js/select.min.js")}" defer></script>
        @endif
        <script src="${WardenAssets.url("/js/admin.js")}" defer></script>
        @if(includePasskeys)
            <script src="${WardenAssets.url("/js/passkeys.js")}" defer></script>
        @endif
        @if(includeCharts)
            <script src="${WardenAssets.url("/js/activity-metrics.min.js")}" defer></script>
        @endif
        @if(includeBrandingPreview)
            <script src="${WardenAssets.url("/js/branding-preview.js")}" defer></script>
        @endif
        @if(includeBrandingHub)
            <script src="${WardenAssets.url("/js/branding-hub.js")}" defer></script>
        @endif
    `,
    content = @`
        <a href="#main-content"
           class="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 btn"
           data-variant="outline">
            ${localizer.localize("admin.header.skipToContent")}
        </a>
        <div id="warden-live-region" class="sr-only" aria-live="polite" aria-atomic="true"></div>
        @template.components.sidebar(localizer = localizer, layout = layout)
        <main class="min-h-screen min-w-0 flex flex-col bg-background"
              hx-boost="true"
              data-csrf-header="${layout.csrfHeaderName()}"
              data-csrf-token="${layout.csrfToken()}"
              hx-headers='{"${layout.csrfHeaderName()}": "${layout.csrfToken()}"}'>
            @template.components.header(localizer = localizer, layout = layout)
            <div id="main-content" tabindex="-1" class="w-full min-w-0 ${wideContent ? "max-w-[1440px]" : "max-w-6xl"} mx-auto px-6 py-6 flex-1 focus:outline-none">
                ${content}
            </div>
            @template.components.command_dialog(localizer = localizer, layout = layout)
        </main>
        @template.components.confirm_dialog(localizer = localizer)
    `
)
