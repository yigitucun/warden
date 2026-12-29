@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.attackprotection.domain.RealmAttackProtection
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param RealmAttackProtection settings

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.attackProtection.title"),
    content = @`
        <div class="max-w-4xl mx-auto space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.attackProtection.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.description", realm.name())}</p>
            </div>

            <div class="space-y-3">
                <a href="/admin/realms/${realm.name()}/attack-protection/bot-detection"
                   class="group flex items-center gap-4 rounded-xl border border-border bg-card p-5 transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                    <span class="flex size-10 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50 text-foreground">
                        @template.tag.icon(name = "bot", className = "size-5 shrink-0")
                    </span>
                    <span class="min-w-0 flex-1 space-y-0.5">
                        <span class="block text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.botDetection.title")}</span>
                        <span class="block text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.overview.botDetection.summary")}</span>
                    </span>
                    <span class="flex shrink-0 items-center gap-3">
                        @template.tag.statusBadge(
                            variant = settings.turnstileEnabled() ? "success" : "neutral",
                            label = @`${settings.turnstileEnabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`
                        )
                        @template.tag.icon(name = "chevron-right", className = "size-4 shrink-0 text-muted-foreground transition-transform group-hover:translate-x-0.5")
                    </span>
                </a>

                <a href="/admin/realms/${realm.name()}/attack-protection/ip-throttling"
                   class="group flex items-center gap-4 rounded-xl border border-border bg-card p-5 transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                    <span class="flex size-10 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50 text-foreground">
                        @template.tag.icon(name = "shield-alert", className = "size-5 shrink-0")
                    </span>
                    <span class="min-w-0 flex-1 space-y-0.5">
                        <span class="block text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.ipThrottle.title")}</span>
                        <span class="block text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.overview.ipThrottle.summary")}</span>
                    </span>
                    <span class="flex shrink-0 items-center gap-3">
                        @template.tag.statusBadge(
                            variant = settings.ipThrottleEnabled() ? "success" : "neutral",
                            label = @`${settings.ipThrottleEnabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`
                        )
                        @template.tag.icon(name = "chevron-right", className = "size-4 shrink-0 text-muted-foreground transition-transform group-hover:translate-x-0.5")
                    </span>
                </a>

                <a href="/admin/realms/${realm.name()}/attack-protection/brute-force"
                   class="group flex items-center gap-4 rounded-xl border border-border bg-card p-5 transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                    <span class="flex size-10 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50 text-foreground">
                        @template.tag.icon(name = "lock", className = "size-5 shrink-0")
                    </span>
                    <span class="min-w-0 flex-1 space-y-0.5">
                        <span class="block text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.bruteForce.title")}</span>
                        <span class="block text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.overview.bruteForce.summary")}</span>
                    </span>
                    <span class="flex shrink-0 items-center gap-3">
                        @template.tag.statusBadge(
                            variant = settings.bruteForceEnabled() ? "success" : "neutral",
                            label = @`${settings.bruteForceEnabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`
                        )
                        @template.tag.icon(name = "chevron-right", className = "size-4 shrink-0 text-muted-foreground transition-transform group-hover:translate-x-0.5")
                    </span>
                </a>

                <a href="/admin/realms/${realm.name()}/attack-protection/breached-passwords"
                   class="group flex items-center gap-4 rounded-xl border border-border bg-card p-5 transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                    <span class="flex size-10 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50 text-foreground">
                        @template.tag.icon(name = "keys", className = "size-5 shrink-0")
                    </span>
                    <span class="min-w-0 flex-1 space-y-0.5">
                        <span class="block text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.hibp.title")}</span>
                        <span class="block text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.overview.hibp.summary")}</span>
                    </span>
                    <span class="flex shrink-0 items-center gap-3">
                        @template.tag.statusBadge(
                            variant = settings.hibpEnabled() ? "success" : "neutral",
                            label = @`${settings.hibpEnabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`
                        )
                        @template.tag.icon(name = "chevron-right", className = "size-4 shrink-0 text-muted-foreground transition-transform group-hover:translate-x-0.5")
                    </span>
                </a>

                <a href="/admin/realms/${realm.name()}/attack-protection/signup-protection"
                   class="group flex items-center gap-4 rounded-xl border border-border bg-card p-5 transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                    <span class="flex size-10 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50 text-foreground">
                        @template.tag.icon(name = "shield-ban", className = "size-5 shrink-0")
                    </span>
                    <span class="min-w-0 flex-1 space-y-0.5">
                        <span class="block text-sm font-semibold text-foreground">${localizer.localize("admin.attackProtection.signup.title")}</span>
                        <span class="block text-sm text-muted-foreground">${localizer.localize("admin.attackProtection.overview.signup.summary")}</span>
                    </span>
                    <span class="flex shrink-0 items-center gap-3">
                        !{
                            boolean anySignupProtection = settings.blockDisposableEmails()
                                    || settings.blockEmailSubaddresses()
                                    || settings.preventUserEnumeration();
                        }
                        @template.tag.statusBadge(
                            variant = anySignupProtection ? "success" : "neutral",
                            label = @`${anySignupProtection ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`
                        )
                        @template.tag.icon(name = "chevron-right", className = "size-4 shrink-0 text-muted-foreground transition-transform group-hover:translate-x-0.5")
                    </span>
                </a>
            </div>
        </div>
    `
)
