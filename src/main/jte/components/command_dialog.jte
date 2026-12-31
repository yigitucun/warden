@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout

!{String realmName = layout.activeRealm().name();}

<dialog id="warden-command-dialog"
        class="command-dialog"
        aria-label="${localizer.text("admin.header.command.ariaLabel")}">
    <div class="command rounded-xl border border-border bg-popover text-popover-foreground shadow-lg"
         data-command-palette="true">
        <header class="border-b border-border px-3 gap-2 h-11">
            @template.tag.icon(name = "search", className = "size-4 shrink-0 text-muted-foreground")
            <input id="warden-command-input"
                   type="text"
                   name="q"
                   autocomplete="off"
                   spellcheck="false"
                   role="combobox"
                   aria-autocomplete="list"
                   aria-expanded="true"
                   aria-controls="warden-command-listbox"
                   placeholder="${localizer.text("admin.header.command.placeholder")}"
                   hx-get="/admin/command/search?realm=${realmName}"
                   hx-trigger="input changed delay:200ms, search"
                   hx-target="#warden-command-results"
                   hx-swap="innerHTML"
                   hx-indicator="#warden-command-spinner"
                   hx-disinherit="hx-target hx-swap"
                   class="h-11 text-sm text-foreground placeholder:text-muted-foreground" />
            <span id="warden-command-spinner"
                  class="warden-search-spinner text-muted-foreground shrink-0"
                  aria-hidden="true">
                @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
            </span>
            <button type="button"
                    data-dialog-close="true"
                    class="inline-flex items-center rounded border border-border bg-muted px-1.5 py-0.5 font-mono text-[10px] font-medium text-muted-foreground hover:text-foreground shrink-0"
                    aria-label="${localizer.text("common.close")}">
                Esc
            </button>
        </header>

        <div role="listbox"
             id="warden-command-listbox"
             data-empty="${localizer.text("admin.header.command.empty")}"
             class="max-h-[min(24rem,60vh)] p-1.5 text-sm">
            <div role="group" aria-labelledby="cmd-group-jump">
                <div role="heading" id="cmd-group-jump" class="px-2 py-1.5 text-xs font-medium text-muted-foreground">
                    ${localizer.localize("admin.header.command.group.jumpTo")}
                </div>
                <a href="/admin?realm=${realmName}" role="option" data-keywords="overview home dashboard"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "overview", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.overview")}</span>
                </a>
                <a href="/admin/realms/${realmName}/organizations" role="option" data-keywords="organizations orgs tenants b2b"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "building-2", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.organizations")}</span>
                </a>
                <a href="/admin/realms/${realmName}/users" role="option" data-keywords="users directory accounts members"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "users", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.users")}</span>
                </a>
                <a href="/admin/realms/${realmName}/invitations" role="option" data-keywords="invitations invites onboarding"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "send", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.invitations")}</span>
                </a>
                <a href="/admin/realms/${realmName}/groups" role="option" data-keywords="groups directory teams"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "groups", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.groups")}</span>
                </a>
                @if(layout.canEditActiveRealm())
                    <a href="/admin/realms/${realmName}/scim" role="option" data-keywords="scim provisioning okta entra sync tokens directory"
                       class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                        @template.tag.icon(name = "arrow-left-right", className = "size-4 shrink-0 text-muted-foreground")
                        <span class="truncate">${localizer.localize("admin.nav.scim")}</span>
                    </a>
                @endif
                <a href="/admin/realms/${realmName}/roles" role="option" data-keywords="roles rbac permissions"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "shield", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.roles")}</span>
                </a>
                <a href="/admin/realms/${realmName}/clients" role="option" data-keywords="clients applications oauth2 oidc apps"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "clients", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.clients")}</span>
                </a>
                <a href="/admin/realms/${realmName}/apis" role="option" data-keywords="apis resource servers scopes"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "server", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.apis")}</span>
                </a>
                <a href="/admin/realms/${realmName}/identity-providers" role="option" data-keywords="identity providers idp sso social google github"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "link-2", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.identityProviders")}</span>
                </a>
                <a href="/admin/realms/${realmName}/security-center" role="option" data-keywords="security center threats alerts blocked ips"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "shield-check", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.securityCenter")}</span>
                </a>
                <a href="/admin/realms/${realmName}/audit-logs" role="option" data-keywords="audit logs events activity history"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "activity", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.auditLogs")}</span>
                </a>
                <a href="/admin/realms/${realmName}/email" role="option" data-keywords="mail email smtp delivery"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "mail", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.mail")}</span>
                </a>
                <a href="/admin/realms/${realmName}/email-templates" role="option" data-keywords="email templates html"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "file-text", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.emailTemplates")}</span>
                </a>
                <a href="/admin/realms/${realmName}/branding" role="option" data-keywords="branding theme logo colors"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "palette", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.branding")}</span>
                </a>
                <a href="/admin/realms/${realmName}/forward-auth" role="option" data-keywords="forward auth outpost proxy traefik nginx caddy"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "lock", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.forwardAuth")}</span>
                </a>
                <a href="/admin/realms/${realmName}/webhooks" role="option" data-keywords="webhooks callbacks events"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "webhook", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.webhooks")}</span>
                </a>
                <a href="/admin/realms/${realmName}/mfa" role="option" data-keywords="mfa multi-factor totp passkey webauthn"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "shield", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.mfa")}</span>
                </a>
                <a href="/admin/realms/${realmName}/attack-protection" role="option" data-keywords="attack protection brute force bot turnstile altcha"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "shield-alert", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.attackProtection")}</span>
                </a>
                <a href="/admin/realms/${realmName}/keys" role="option" data-keywords="keys signing jwks rotation"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "keys", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.signingKeys")}</span>
                </a>
                <a href="/admin/realms/${realmName}/sessions" role="option" data-keywords="sessions active devices"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "monitor", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.sessions")}</span>
                </a>
                <a href="/admin/realms/${realmName}" role="option" data-keywords="settings realm config policy"
                   class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                    @template.tag.icon(name = "settings", className = "size-4 shrink-0 text-muted-foreground")
                    <span class="truncate">${localizer.localize("admin.nav.settings")}</span>
                </a>
                @if(layout.canManageRealms())
                    <a href="/admin/realms" role="option" data-keywords="manage realms tenants switch"
                       class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                        @template.tag.icon(name = "globe", className = "size-4 shrink-0 text-muted-foreground")
                        <span class="truncate">${localizer.localize("admin.nav.manageRealms")}</span>
                    </a>
                @endif
            </div>
            <div id="warden-command-results"></div>
        </div>
    </div>
</dialog>
