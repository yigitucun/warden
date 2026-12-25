@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param IdentityProvider provider

!{String providerId = provider.id().toString();}
!{String baseUrl = "/admin/realms/" + realm.name() + "/identity-providers/" + providerId;}

<div id="idp-row-${providerId}" class="flex items-center justify-between gap-4 px-5 py-4 hover:bg-muted/30 transition-colors">
    <div class="flex items-center gap-3.5 min-w-0">
        <div class="size-10 rounded-lg border bg-card flex items-center justify-center shrink-0">
            @template.tag.icon(name = provider.providerType().iconName(), className = "size-5 shrink-0")
        </div>
        <div class="flex flex-col gap-0.5 min-w-0">
            <a href="${baseUrl}"
               class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs truncate">
                ${provider.displayName()}
            </a>
            <div class="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                <span class="font-mono">${provider.alias()}</span>
                <span aria-hidden="true">&middot;</span>
                <span>${provider.preset().defaultDisplayName()}</span>
            </div>
        </div>
    </div>

    <div class="flex items-center gap-2.5 shrink-0">
        @if(provider.autoCreateUsers())
            <span class="hidden sm:inline-flex badge" data-variant="secondary">${localizer.localize("admin.idp.badge.autoCreate")}</span>
        @endif

        @if(provider.enabled())
            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
        @else
            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
        @endif

        <div id="idp-actions-${providerId}" class="dropdown-menu">
            <button type="button"
                    id="idp-actions-${providerId}-trigger"
                    class="btn"
                    data-variant="ghost"
                    data-size="icon-sm"
                    aria-haspopup="menu"
                    aria-controls="idp-actions-${providerId}-menu"
                    aria-expanded="false"
                    aria-label="${localizer.text("common.actions")}">
                @template.tag.icon(name = "more-horizontal")
            </button>
            <div id="idp-actions-${providerId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[11rem]">
                <div role="menu" id="idp-actions-${providerId}-menu" aria-labelledby="idp-actions-${providerId}-trigger">
                    <a href="${baseUrl}" role="menuitem">
                        <span>${localizer.localize("common.edit")}</span>
                    </a>
                    <hr role="separator" />
                    <form method="post"
                          action="${baseUrl}/status"
                          hx-post="${baseUrl}/status"
                          hx-target="#idp-row-${providerId}"
                          hx-swap="outerHTML"
                          hx-disinherit="hx-target hx-swap"
                          class="w-full">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <input type="hidden" name="enabled" value="${provider.enabled() ? "false" : "true"}">
                        <input type="hidden" name="view" value="row">
                        <button type="submit" role="menuitem" class="w-full text-left">
                            @if(provider.enabled())
                                <span>${localizer.localize("common.disable")}</span>
                            @else
                                <span>${localizer.localize("common.enable")}</span>
                            @endif
                        </button>
                    </form>
                    <form method="post"
                          action="${baseUrl}/delete"
                          hx-delete="${baseUrl}"
                          hx-confirm="${localizer.text("admin.idp.danger.confirm", provider.alias())}"
                          class="w-full">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                        <button type="submit" role="menuitem" data-variant="destructive" class="w-full text-left">
                            <span>${localizer.localize("common.delete")}</span>
                        </button>
                    </form>
                </div>
            </div>
        </div>
    </div>
</div>
