@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout

<header class="h-14 border-b px-6 flex items-center justify-between gap-3 bg-background">
    <div class="flex items-center gap-3 min-w-0">
        <button type="button"
                class="btn shrink-0"
                data-variant="ghost"
                data-size="icon-sm"
                aria-controls="sidebar"
                aria-expanded="true"
                aria-label="${localizer.text("admin.header.toggleSidebar")}"
                onclick="document.getElementById('sidebar').toggle()">
            @template.tag.icon(name = "panel-left")
        </button>
        <span class="badge font-mono truncate" data-variant="secondary">${layout.activeRealm().name()}</span>
    </div>
    <div class="flex items-center gap-3 min-w-0">
        <span class="text-sm font-medium text-foreground truncate max-w-[10rem] sm:max-w-[16rem]">${layout.username()}</span>
        <form method="post" action="/realms/${layout.logoutRealmName()}/logout" hx-boost="false" class="shrink-0">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
            <button type="submit" class="btn whitespace-nowrap" data-variant="outline">${localizer.localize("admin.header.signOut")}</button>
        </form>
    </div>
</header>
