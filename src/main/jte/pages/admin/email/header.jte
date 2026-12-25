@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param Realm realm
@param String activeTab = "provider"

!{String realmName = realm.name();}

<div class="space-y-4">
    <div class="space-y-1">
        <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.email.title")}</h1>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.email.description", realmName)}</p>
    </div>

    <div class="border-b border-border overflow-x-auto">
        <nav aria-label="${localizer.text("admin.email.tabs.label")}" class="tabs h-auto pb-1.5 min-w-max gap-4" data-variant="line">
            <a href="/admin/realms/${realmName}/email"
               aria-current="${"provider".equals(activeTab) ? "page" : null}"
               class="px-1 py-2">
                ${localizer.localize("admin.email.tab.provider")}
            </a>
            <a href="/admin/realms/${realmName}/email-templates"
               aria-current="${"templates".equals(activeTab) ? "page" : null}"
               class="px-1 py-2">
                ${localizer.localize("admin.email.tab.templates")}
            </a>
        </nav>
    </div>
</div>
