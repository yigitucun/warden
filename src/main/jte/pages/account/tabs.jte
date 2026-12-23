@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String activeAccountTab = "general"

<nav aria-label="${localizer.text("account.nav.label")}" class="border-b overflow-x-auto">
    <div class="flex items-center gap-6 min-w-max">
        <a href="/realms/${realmName}/account?tab=general"
           aria-current="${"general".equals(activeAccountTab) ? "page" : null}"
           class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"general".equals(activeAccountTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
            ${localizer.localize("account.tabs.general")}
        </a>
        <a href="/realms/${realmName}/account?tab=sessions"
           aria-current="${"sessions".equals(activeAccountTab) ? "page" : null}"
           class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"sessions".equals(activeAccountTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
            ${localizer.localize("account.tabs.sessions")}
        </a>
        <a href="/realms/${realmName}/account?tab=apps"
           aria-current="${"apps".equals(activeAccountTab) ? "page" : null}"
           class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"apps".equals(activeAccountTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
            ${localizer.localize("account.tabs.connectedApps")}
        </a>
        <a href="/realms/${realmName}/account/security"
           aria-current="${"security".equals(activeAccountTab) ? "page" : null}"
           class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"security".equals(activeAccountTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
            ${localizer.localize("account.nav.security")}
        </a>
    </div>
</nav>
