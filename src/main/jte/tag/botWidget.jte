@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param boolean required = false
@param BotDetectionProvider provider = null
@param String realmName = ""
@param String siteKey = null
@param String action = "login"
@param String altchaChallengeJson = null

!{
    BotDetectionProvider effectiveProvider = provider != null
            ? provider
            : (required && siteKey != null && !siteKey.isBlank() ? BotDetectionProvider.TURNSTILE : null);
}

@if(required && effectiveProvider != null)
    @if(effectiveProvider == BotDetectionProvider.ALTCHA)
        <div class="pt-1"
             data-warden-altcha="true"
             data-challenge-url="/realms/${realmName}/bot-challenge?flow=${action}"
             data-altcha-challenge="${altchaChallengeJson != null ? altchaChallengeJson : ""}"
             data-label-verify="${localizer.text("attackProtection.altcha.verify")}"
             data-label-verifying="${localizer.text("attackProtection.altcha.verifying")}"
             data-label-verified="${localizer.text("attackProtection.altcha.verified")}"
             data-label-error="${localizer.text("attackProtection.altcha.error")}"
             data-label-insecure-context="${localizer.text("attackProtection.altcha.insecureContext")}"></div>
    @elseif(siteKey != null && !siteKey.isBlank())
        @if(effectiveProvider == BotDetectionProvider.TURNSTILE)
            <div class="flex justify-center pt-1">
                <div class="cf-turnstile"
                     data-sitekey="${siteKey}"
                     data-action="${action}"
                     data-theme="auto"
                     data-warden-captcha="turnstile"
                     data-warden-turnstile="true"></div>
            </div>
        @elseif(effectiveProvider == BotDetectionProvider.RECAPTCHA_V2)
            <div class="flex justify-center pt-1">
                <div class="g-recaptcha"
                     data-sitekey="${siteKey}"
                     data-theme="light"
                     data-warden-captcha="recaptcha"></div>
            </div>
        @elseif(effectiveProvider == BotDetectionProvider.HCAPTCHA)
            <div class="flex justify-center pt-1">
                <div class="h-captcha"
                     data-sitekey="${siteKey}"
                     data-theme="light"
                     data-warden-captcha="hcaptcha"></div>
            </div>
        @endif
    @endif
@endif
