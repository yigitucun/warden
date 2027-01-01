@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.oauth2.web.PendingCallbackConfirmation
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String principalName
@param PendingCallbackConfirmation pending
@param String csrfParameterName
@param String csrfToken

!{
    String effectiveRealmBrand = localizer.effectiveBrandName(realmBranding, realmDisplayName);
}

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("callbackConfirm.pageTitle", effectiveRealmBrand),
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    branding = realmBranding,
    maxWidthClass = "max-w-md",
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-5">
            <div class="flex items-start gap-3">
                @template.tag.icon(name = "alert-triangle", className = "size-5 shrink-0 text-foreground mt-0.5")
                <div class="wb-auth-header space-y-1 min-w-0">
                    <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground">
                        ${localizer.localize("callbackConfirm.title")}
                    </h1>
                    <p class="wb-auth-subtitle text-sm text-muted-foreground">
                        ${localizer.localize("callbackConfirm.subtitle", pending.clientName())}
                    </p>
                </div>
            </div>

            <dl class="rounded-md border bg-muted/40 p-3.5 space-y-2.5 text-sm">
                <div class="flex flex-wrap items-center justify-between gap-2">
                    <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("callbackConfirm.clientLabel")}</dt>
                    <dd class="flex items-center gap-2 min-w-0">
                        <span class="font-mono text-xs text-foreground break-all">${pending.clientId()}</span>
                        <span class="badge font-mono" data-variant="secondary">${pending.applicationType()}</span>
                    </dd>
                </div>
                <div class="border-t pt-2.5 space-y-1">
                    <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("callbackConfirm.redirectUriLabel")}</dt>
                    <dd class="font-mono text-xs text-foreground break-all select-all">${pending.redirectUri()}</dd>
                </div>
                <div class="border-t pt-2.5 flex items-center justify-between gap-2">
                    <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("consent.accountLabel")}</dt>
                    <dd class="text-xs font-medium text-foreground">${principalName}</dd>
                </div>
            </dl>

            <p class="text-xs text-muted-foreground leading-relaxed">
                ${localizer.localize("callbackConfirm.warning")}
            </p>

            <div class="space-y-2.5 pt-1">
                <form method="post" action="/realms/${realmName}/oauth2/callback-confirmation">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    <input type="hidden" name="token" value="${pending.token()}">
                    <input type="hidden" name="decision" value="approve">
                    <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                        ${localizer.localize("callbackConfirm.action.continue")}
                    </button>
                </form>

                <form method="post" action="/realms/${realmName}/oauth2/callback-confirmation">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                    <input type="hidden" name="token" value="${pending.token()}">
                    <input type="hidden" name="decision" value="deny">
                    <button type="submit" class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default">
                        ${localizer.localize("callbackConfirm.action.cancel")}
                    </button>
                </form>
            </div>
        </div>
    `
)
