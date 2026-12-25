@import com.yigitucun.warden.email.application.EmailTemplateService.RenderedTemplateResult
@import com.yigitucun.warden.email.domain.EmailTemplateKey
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param RenderedTemplateResult preview
@param EmailTemplateKey templateKey

<div data-email-preview-root class="space-y-0 rounded-lg border border-border overflow-hidden bg-background">
    <div class="border-b border-border bg-muted/30 px-4 py-3 space-y-1.5 text-sm">
        <div class="flex items-baseline gap-2 min-w-0">
            <span class="text-xs font-medium uppercase tracking-wide text-muted-foreground shrink-0 w-16">${localizer.localize("admin.emailTemplates.preview.from")}</span>
            <span class="font-mono text-xs text-foreground truncate">${preview.displayFrom()}</span>
        </div>
        <div class="flex items-baseline gap-2 min-w-0">
            <span class="text-xs font-medium uppercase tracking-wide text-muted-foreground shrink-0 w-16">${localizer.localize("admin.emailTemplates.preview.subject")}</span>
            <span class="font-medium text-foreground truncate">${preview.subject()}</span>
        </div>
    </div>
    <textarea class="hidden"
              aria-hidden="true"
              tabindex="-1"
              readonly
              data-email-preview-source>${preview.htmlBody()}</textarea>
    <iframe sandbox=""
            data-email-preview-frame
            title="${localizer.text("admin.emailTemplates.preview.iframeTitle", localizer.text(templateKey.titleKey()))}"
            class="block w-full min-h-[540px] h-[540px] border-0 bg-white"></iframe>
</div>
