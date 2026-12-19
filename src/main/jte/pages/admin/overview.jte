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
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.overview.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.overview.description")}</p>
            </div>

            <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                <div class="rounded-xl border bg-card p-5 space-y-1">
                    <p class="text-sm font-medium text-muted-foreground">${localizer.localize("admin.overview.totalRealms")}</p>
                    <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${totalRealmsCount}</p>
                </div>
                <div class="rounded-xl border bg-card p-5 space-y-1">
                    <p class="text-sm font-medium text-muted-foreground">${localizer.localize("admin.overview.enabledRealms")}</p>
                    <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${enabledRealmsCount}</p>
                </div>
                <div class="rounded-xl border bg-card p-5 space-y-1 min-w-0">
                    <p class="text-sm font-medium text-muted-foreground">${localizer.localize("admin.overview.activeRealm")}</p>
                    <div class="flex flex-wrap items-baseline gap-2 min-w-0">
                        <p class="text-2xl font-semibold tracking-tight text-foreground truncate">
                            ${layout.activeRealm().displayName() != null ? layout.activeRealm().displayName() : layout.activeRealm().name()}
                        </p>
                        <span class="font-mono text-xs text-muted-foreground truncate">${layout.activeRealm().name()}</span>
                    </div>
                </div>
                <div class="rounded-xl border bg-card p-5 space-y-1">
                    <p class="text-sm font-medium text-muted-foreground">${localizer.localize("admin.overview.realmUsers")}</p>
                    <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${activeRealmUsersCount}</p>
                </div>
                <div class="rounded-xl border bg-card p-5 space-y-1">
                    <p class="text-sm font-medium text-muted-foreground">${localizer.localize("admin.overview.realmClients")}</p>
                    <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${activeRealmClientsCount}</p>
                </div>
                <div class="rounded-xl border bg-card p-5 space-y-1">
                    <p class="text-sm font-medium text-muted-foreground">${localizer.localize("admin.overview.realmKeys")}</p>
                    <p class="text-2xl font-semibold tracking-tight text-foreground tabular-nums">${activeRealmKeysCount}</p>
                </div>
            </div>
        </div>
    `
)
