@import com.yigitucun.warden.attackprotection.application.BotDetectionProviderVerifier.BotProviderTestResult
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param BotProviderTestResult result

<div id="bot-test-result" class="pt-1">
    @if(result.reachable() && result.validCredentials())
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("admin.attackProtection.bot.test.successTitle")}</h2>
            <section>${localizer.localize(result.messageKey())}</section>
        </div>
    @else
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("admin.attackProtection.bot.test.failedTitle")}</h2>
            <section>${localizer.localize(result.messageKey())}</section>
        </div>
    @endif
</div>
