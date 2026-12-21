@import java.util.List
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.oauth2.web.ConsentScopeOption
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String clientId
@param String clientName
@param String principalName
@param String state
@param String userCode = null
@param String formAction
@param List<ConsentScopeOption> scopesToApprove = List.of()
@param List<ConsentScopeOption> previouslyApprovedScopes = List.of()
@param boolean openidRequested = false
@param String csrfParameterName
@param String csrfToken

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("consent.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    maxWidthClass = "max-w-md",
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-2">
                <div class="flex flex-wrap items-center justify-between gap-2">
                    <h1 class="text-lg font-semibold tracking-tight text-foreground min-w-0 truncate">
                        ${localizer.localize("consent.title")}
                    </h1>
                    <span class="badge font-mono shrink-0" data-variant="secondary">${realmName}</span>
                </div>
                <p class="text-sm text-muted-foreground">
                    ${localizer.localize("consent.subtitle", clientName)}
                </p>
                <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground pt-1">
                    <span>
                        ${localizer.localize("consent.accountLabel")}
                        <strong class="font-medium text-foreground">${principalName}</strong>
                    </span>
                    <span aria-hidden="true">·</span>
                    <span class="font-mono">${clientId}</span>
                </div>
            </div>

            <form method="post" action="${formAction}" class="space-y-5">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <input type="hidden" name="client_id" value="${clientId}">
                <input type="hidden" name="state" value="${state}">
                @if(userCode != null && !userCode.isBlank())
                    <input type="hidden" name="user_code" value="${userCode}">
                @endif

                @if(openidRequested)
                    <div class="rounded-md border bg-muted/40 p-3 flex items-start gap-2.5 text-sm">
                        @template.tag.icon(name = "shield", className = "size-4 shrink-0 text-muted-foreground mt-0.5")
                        <div class="space-y-0.5 min-w-0">
                            <p class="font-medium text-foreground">${localizer.localize("consent.openid.title")}</p>
                            <p class="text-xs text-muted-foreground">${localizer.localize("consent.openid.description")}</p>
                        </div>
                    </div>
                @endif

                @if(!scopesToApprove.isEmpty())
                    <fieldset class="space-y-2.5">
                        <legend class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                            ${localizer.localize("consent.section.requested")}
                        </legend>
                        <div class="space-y-2">
                            @for(ConsentScopeOption option : scopesToApprove)
                                <label class="flex items-start gap-3 rounded-md border p-3 cursor-pointer hover:bg-muted/30 transition-colors">
                                    <input type="checkbox"
                                           class="input shrink-0 mt-0.5"
                                           name="scope"
                                           value="${option.scope()}"
                                           checked>
                                    <span class="space-y-0.5 min-w-0">
                                        <span class="flex flex-wrap items-center gap-2">
                                            <span class="text-sm font-medium text-foreground">${option.label()}</span>
                                            <span class="badge font-mono text-[10px]" data-variant="secondary">${option.scope()}</span>
                                        </span>
                                        <span class="block text-xs text-muted-foreground">${option.description()}</span>
                                    </span>
                                </label>
                            @endfor
                        </div>
                    </fieldset>
                @endif

                @if(!previouslyApprovedScopes.isEmpty())
                    <div class="space-y-2.5">
                        <h2 class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                            ${localizer.localize("consent.section.previouslyApproved")}
                        </h2>
                        <ul class="space-y-2">
                            @for(ConsentScopeOption option : previouslyApprovedScopes)
                                <li class="flex items-start gap-3 rounded-md border bg-muted/30 p-3">
                                    @template.tag.icon(name = "check-circle", className = "size-4 shrink-0 text-muted-foreground mt-0.5")
                                    <div class="space-y-0.5 min-w-0">
                                        <div class="flex flex-wrap items-center gap-2">
                                            <span class="text-sm font-medium text-foreground">${option.label()}</span>
                                            <span class="badge font-mono text-[10px]" data-variant="outline">${option.scope()}</span>
                                        </div>
                                        <p class="text-xs text-muted-foreground">${option.description()}</p>
                                    </div>
                                </li>
                            @endfor
                        </ul>
                    </div>
                @endif

                <div class="pt-1">
                    <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                        ${localizer.localize("consent.action.approve")}
                    </button>
                </div>
            </form>

            <form method="post" action="${formAction}">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <input type="hidden" name="client_id" value="${clientId}">
                <input type="hidden" name="state" value="${state}">
                @if(userCode != null && !userCode.isBlank())
                    <input type="hidden" name="user_code" value="${userCode}">
                @endif
                <button type="submit" class="btn w-full" data-variant="outline" data-size="default">
                    ${localizer.localize("consent.action.deny")}
                </button>
            </form>
        </div>
    `
)
