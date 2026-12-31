@import java.util.List
@import java.util.Map
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.oauth2.web.ConsentScopeOption
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String principalName
@param String userCode = ""
@param boolean activated = false
@param boolean denied = false
@param boolean invalidCodeError = false
@param boolean rateLimitedError = false
@param boolean pendingConfirmation = false
@param String clientId = ""
@param String clientName = ""
@param boolean openidRequested = false
@param List<ConsentScopeOption> scopeOptions = List.of()
@param String formAction
@param String csrfParameterName
@param String csrfToken

!{
    String effectiveRealmBrand = (realmBranding != null && realmBranding.displayName() != null && !realmBranding.displayName().isBlank())
            ? realmBranding.displayName()
            : realmDisplayName;
    Map<String, String> textVars = WardenLocalizer.brandingVars(effectiveRealmBrand, clientName, null, null);
    String resolvedPageTitle = localizer.brandingText(realmBranding, "device-code", "pageTitle", "device.verification.pageTitle", textVars, effectiveRealmBrand);
}

@template.layout.auth(
    localizer = localizer,
    title = resolvedPageTitle,
    realmName = realmName,
    branding = realmBranding,
    maxWidthClass = "max-w-md",
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            @if(activated)
                <div class="wb-auth-header space-y-2">
                    <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">
                        ${localizer.localize("device.verification.activated.title")}
                    </h1>
                    <p class="wb-auth-subtitle text-sm text-muted-foreground">
                        ${localizer.localize("device.verification.activated.description")}
                    </p>
                </div>

                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("device.verification.activated.title")}</h2>
                    <section>${localizer.localize("device.verification.accountLabel")} ${principalName}</section>
                </div>

                <div>
                    <a href="/realms/${realmName}/account" class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default">
                        ${localizer.localize("device.verification.activated.accountLink")}
                    </a>
                </div>
            @elseif(denied)
                <div class="wb-auth-header space-y-2">
                    <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">
                        ${localizer.localize("device.verification.denied.title")}
                    </h1>
                    <p class="wb-auth-subtitle text-sm text-muted-foreground">
                        ${localizer.localize("device.verification.denied.description")}
                    </p>
                </div>

                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("device.verification.denied.title")}</h2>
                    <section>${localizer.localize("device.verification.denied.description")}</section>
                </div>

                <div>
                    <a href="${formAction}" class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default">
                        ${localizer.localize("device.verification.denied.retryLink")}
                    </a>
                </div>
            @elseif(pendingConfirmation)
                <div class="wb-auth-header space-y-2">
                    <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">
                        ${localizer.localize("device.verification.confirm.title")}
                    </h1>
                    <p class="wb-auth-subtitle text-sm text-muted-foreground">
                        ${localizer.localize("device.verification.confirm.subtitle", clientName)}
                    </p>
                    <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground pt-1">
                        <span>
                            ${localizer.localize("device.verification.accountLabel")}
                            <strong class="font-medium text-foreground">${principalName}</strong>
                        </span>
                        <span aria-hidden="true">·</span>
                        <span class="font-mono">${clientId}</span>
                    </div>
                </div>

                <div class="rounded-md border bg-muted/40 p-3 text-center space-y-1">
                    <p class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                        ${localizer.localize("device.verification.confirm.codeLabel")}
                    </p>
                    <p class="font-mono text-xl font-semibold tracking-widest text-foreground tabular-nums">
                        ${userCode}
                    </p>
                </div>

                @if(openidRequested)
                    <div class="rounded-md border bg-muted/40 p-3 flex items-start gap-2.5 text-sm">
                        @template.tag.icon(name = "shield", className = "size-4 shrink-0 text-muted-foreground mt-0.5")
                        <div class="space-y-0.5 min-w-0">
                            <p class="font-medium text-foreground">${localizer.localize("consent.openid.title")}</p>
                            <p class="text-xs text-muted-foreground">${localizer.localize("consent.openid.description")}</p>
                        </div>
                    </div>
                @endif

                @if(!scopeOptions.isEmpty())
                    <div class="space-y-2.5">
                        <h2 class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                            ${localizer.localize("device.verification.confirm.scopesTitle")}
                        </h2>
                        <ul class="space-y-2">
                            @for(ConsentScopeOption option : scopeOptions)
                                <li class="flex items-start gap-3 rounded-md border p-3">
                                    @template.tag.icon(name = "check-circle", className = "size-4 shrink-0 text-muted-foreground mt-0.5")
                                    <div class="space-y-0.5 min-w-0">
                                        <div class="flex flex-wrap items-center gap-2">
                                            <span class="text-sm font-medium text-foreground">${option.label()}</span>
                                            <span class="badge font-mono text-[10px]" data-variant="secondary">${option.scope()}</span>
                                        </div>
                                        <p class="text-xs text-muted-foreground">${option.description()}</p>
                                    </div>
                                </li>
                            @endfor
                        </ul>
                    </div>
                @endif

                <div class="space-y-2.5 pt-1">
                    <form method="post" action="${formAction}">
                        <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                        <input type="hidden" name="user_code" value="${userCode}">
                        <input type="hidden" name="decision" value="approve">
                        <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                            ${localizer.localize("device.verification.confirm.approve")}
                        </button>
                    </form>

                    <form method="post" action="${formAction}">
                        <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                        <input type="hidden" name="user_code" value="${userCode}">
                        <input type="hidden" name="decision" value="deny">
                        <button type="submit" class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default">
                            ${localizer.brandingText(realmBranding, "device-code", "secondaryButtonText", "device.verification.confirm.deny", textVars)}
                        </button>
                    </form>
                </div>
            @else
                <div class="wb-auth-header space-y-2">
                    <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">
                        ${localizer.brandingText(realmBranding, "device-code", "title", "device.verification.title", textVars)}
                    </h1>
                    <p class="wb-auth-subtitle text-sm text-muted-foreground">
                        ${localizer.brandingText(realmBranding, "device-code", "description", "device.verification.subtitle", textVars)}
                    </p>
                    <div class="text-xs text-muted-foreground pt-1">
                        <span>
                            ${localizer.localize("device.verification.accountLabel")}
                            <strong class="font-medium text-foreground">${principalName}</strong>
                        </span>
                    </div>
                </div>

                @if(rateLimitedError)
                    <div role="alert" class="alert" data-variant="destructive">
                        @template.tag.icon(name = "alert-circle")
                        <h2>${localizer.localize("error.429.title")}</h2>
                        <section>${localizer.localize("device.verification.error.rateLimited")}</section>
                    </div>
                @elseif(invalidCodeError)
                    <div role="alert" class="alert" data-variant="destructive">
                        @template.tag.icon(name = "alert-circle")
                        <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                        <section>${localizer.localize("device.verification.error.invalidCode")}</section>
                    </div>
                @endif

                <form method="post" action="${formAction}" class="space-y-4">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

                    <div class="space-y-2">
                        <label for="user-code" class="label">${localizer.brandingText(realmBranding, "device-code", "codeLabel", "device.verification.codeLabel", textVars)}</label>
                        <input id="user-code"
                               name="user_code"
                               type="text"
                               value="${userCode}"
                               class="input w-full font-mono text-center tracking-widest uppercase"
                               placeholder="${localizer.brandingText(realmBranding, "device-code", "codePlaceholder", "device.verification.codePlaceholder", textVars)}"
                               aria-describedby="user-code-help"
                               autocomplete="off"
                               autofocus
                               required>
                        <p id="user-code-help" class="text-xs text-muted-foreground">
                            ${localizer.localize("device.verification.codeHelp")}
                        </p>
                    </div>

                    <div class="pt-1">
                        <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                            ${localizer.brandingText(realmBranding, "device-code", "buttonText", "device.verification.submit", textVars)}
                        </button>
                    </div>
                </form>
            @endif
        </div>
    `
)
