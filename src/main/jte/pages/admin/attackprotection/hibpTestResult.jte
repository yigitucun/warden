@import com.yigitucun.warden.attackprotection.application.BreachedPasswordService.HibpConnectivityResult
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param HibpConnectivityResult testResult

@if(testResult.reachable())
    <div role="status" class="alert">
        @template.tag.icon(name = "check-circle")
        <h2>${localizer.localize("admin.attackProtection.hibp.test.successTitle")}</h2>
        <section class="tabular-nums">
            ${localizer.localize("admin.attackProtection.hibp.test.successDetail", testResult.latencyMs(), testResult.matchCount())}
        </section>
    </div>
@else
    <div role="alert" class="alert" data-variant="destructive">
        @template.tag.icon(name = "alert-circle")
        <h2>${localizer.localize("admin.attackProtection.hibp.test.failureTitle")}</h2>
        <section class="tabular-nums">
            ${localizer.localize("admin.attackProtection.hibp.test.failureDetail", testResult.errorCode() != null ? testResult.errorCode() : "error", testResult.latencyMs())}
        </section>
    </div>
@endif
