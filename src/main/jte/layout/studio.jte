@import java.util.List
@import gg.jte.Content
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenAssets
@import com.yigitucun.warden.web.WardenLocalizer
@import com.yigitucun.warden.web.WardenToast

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param String pageTitle
@param String studioScript = null
@param List<WardenToast> flashToasts = null
@param Content head = null
@param Content content

!{
    List<WardenToast> resolvedFlashToasts = flashToasts != null ? flashToasts : WardenToast.currentFlashToasts();
}

<!doctype html>
<html lang="${localizer != null ? localizer.languageCode() : "en"}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="icon" type="image/svg+xml" href="${WardenAssets.url("/images/favicon.svg")}">
    <meta name="_csrf" content="${layout.csrfToken()}">
    <meta name="_csrf_header" content="${layout.csrfHeaderName()}">
    <script src="${WardenAssets.url("/js/theme.js")}"></script>
    <link rel="stylesheet" href="${WardenAssets.url("/css/main.css")}">
    <script src="${WardenAssets.url("/js/basecoat.min.js")}" defer></script>
    <script src="${WardenAssets.url("/js/toast.min.js")}" defer></script>
    <script src="${WardenAssets.url("/js/warden-ui.js")}" defer></script>
    @if(studioScript != null && !studioScript.isBlank())
        <script src="${WardenAssets.url(studioScript)}" defer></script>
    @endif
    <title>${localizer.text("admin.pageTitle", pageTitle)}</title>
    @if(head != null)
        ${head}
    @endif
</head>
<body class="h-screen flex flex-col overflow-hidden bg-background text-foreground font-sans">
<div id="warden-live-region" class="sr-only" aria-live="polite" aria-atomic="true"></div>
@if(localizer != null)
    <div id="warden-ui-i18n"
         hidden
         data-loading="${localizer.text("ui.loading")}"
         data-copied="${localizer.text("ui.toast.copied")}"
         data-error="${localizer.text("ui.toast.error")}"
         data-rate-limited="${localizer.text("ui.toast.rateLimited")}"
         data-rate-limited-retry="${localizer.text("ui.toast.rateLimitedRetry")}"
         data-overloaded="${localizer.text("ui.toast.overloaded")}"
         data-overloaded-retry="${localizer.text("ui.toast.overloadedRetry")}"
         data-network-error="${localizer.text("ui.toast.networkError")}"></div>
@endif
@if(!resolvedFlashToasts.isEmpty())
    <div hidden data-warden-flash-toasts>
        @for(WardenToast toast : resolvedFlashToasts)
            <span data-warden-toast
                  data-category="${toast.category()}"
                  data-title="${toast.title()}"
                  data-description="${toast.description() != null ? toast.description() : ""}"></span>
        @endfor
    </div>
@endif
${content}
<ol class="toaster" id="toaster" data-align="end"></ol>
</body>
</html>
