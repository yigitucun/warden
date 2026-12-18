@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param int totalRealmsCount
@param long enabledRealmsCount
@param int activeRealmUsersCount
@param int activeRealmClientsCount
@param int activeRealmKeysCount

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.overview.title"),
    content = @`
        <div class="space-y-6">
            <div class="flex items-center justify-between">
                <div>
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.overview.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.overview.description")}</p>
                </div>
            </div>

            <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                <div class="card">
                    <header>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.overview.totalRealms")}</p>
                        <p class="text-2xl font-semibold tabular-nums">${totalRealmsCount}</p>
                    </header>
                </div>
                <div class="card">
                    <header>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.overview.enabledRealms")}</p>
                        <p class="text-2xl font-semibold tabular-nums">${enabledRealmsCount}</p>
                    </header>
                </div>
                <div class="card">
                    <header>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.overview.activeRealm")}</p>
                        <p class="text-2xl font-semibold tracking-tight">
                            ${layout.activeRealm().displayName() != null ? layout.activeRealm().displayName() : layout.activeRealm().name()}
                        </p>
                        <p class="font-mono text-xs text-muted-foreground">${layout.activeRealm().name()}</p>
                    </header>
                </div>
                <div class="card">
                    <header>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.overview.realmUsers")}</p>
                        <p class="text-2xl font-semibold tabular-nums">${activeRealmUsersCount}</p>
                    </header>
                </div>
                <div class="card">
                    <header>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.overview.realmClients")}</p>
                        <p class="text-2xl font-semibold tabular-nums">${activeRealmClientsCount}</p>
                    </header>
                </div>
                <div class="card">
                    <header>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.overview.realmKeys")}</p>
                        <p class="text-2xl font-semibold tabular-nums">${activeRealmKeysCount}</p>
                    </header>
                </div>
            </div>
        </div>
    `
)
