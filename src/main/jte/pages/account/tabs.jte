@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String activeAccountTab = "general"

<div class="border-b border-border overflow-x-auto">
    <nav aria-label="${localizer.text("account.nav.label")}" class="tabs h-auto pb-1.5 min-w-max gap-4" data-variant="line">
        <a href="/realms/${realmName}/account?tab=general"
           aria-current="${"general".equals(activeAccountTab) ? "page" : null}"
           class="px-1 py-2">
            ${localizer.localize("account.tabs.general")}
        </a>
        <a href="/realms/${realmName}/account?tab=sessions"
           aria-current="${"sessions".equals(activeAccountTab) ? "page" : null}"
           class="px-1 py-2">
            ${localizer.localize("account.tabs.sessions")}
        </a>
        <a href="/realms/${realmName}/account?tab=apps"
           aria-current="${"apps".equals(activeAccountTab) ? "page" : null}"
           class="px-1 py-2">
            ${localizer.localize("account.tabs.connectedApps")}
        </a>
        <a href="/realms/${realmName}/account/security"
           aria-current="${"security".equals(activeAccountTab) ? "page" : null}"
           class="px-1 py-2">
            ${localizer.localize("account.nav.security")}
        </a>
    </nav>
</div>
