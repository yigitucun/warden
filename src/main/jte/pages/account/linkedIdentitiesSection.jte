@import java.time.ZoneOffset
@import java.time.format.DateTimeFormatter
@import java.util.List
@import com.yigitucun.warden.account.web.AccountLinkedIdentityView
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param Realm realm
@param String realmName
@param String csrfParameterName
@param String csrfToken
@param List<AccountLinkedIdentityView> linkedIdentities = List.of()
@param List<IdentityProvider> availableIdentityProviders = List.of()
@param String linkedIdentitiesStatusMessage = null
@param String linkedIdentitiesErrorMessage = null

!{
    DateTimeFormatter timestampFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);
    boolean selfServiceAllowed = realm.allowSelfServiceAccountLinking();
    boolean hasAnyLastAuthGuard = linkedIdentities.stream().anyMatch(item -> !item.canUnlink());
}

<section id="account-linked-identities-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.linkedIdentities.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("account.linkedIdentities.description")}</p>
    </div>

    @if(linkedIdentitiesErrorMessage != null && !linkedIdentitiesErrorMessage.isBlank())
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${linkedIdentitiesErrorMessage}</section>
        </div>
    @endif

    @if(linkedIdentitiesStatusMessage != null && !linkedIdentitiesStatusMessage.isBlank())
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${linkedIdentitiesStatusMessage}</section>
        </div>
    @endif

    @if(!selfServiceAllowed)
        <div role="status" class="alert">
            @template.tag.icon(name = "lock")
            <h2>${localizer.localize("account.linkedIdentities.disabled.title")}</h2>
            <section>${localizer.localize("account.linkedIdentities.disabled.description")}</section>
        </div>
    @endif

    @if(!linkedIdentities.isEmpty() || (selfServiceAllowed && !availableIdentityProviders.isEmpty()))
        <div class="divide-y rounded-lg border">
            @for(AccountLinkedIdentityView identity : linkedIdentities)
                <div class="p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div class="flex items-start gap-3 min-w-0">
                        @template.tag.icon(name = identity.providerIconName(), className = "size-5 shrink-0 text-foreground mt-0.5")
                        <div class="space-y-1 min-w-0">
                            <div class="flex flex-wrap items-center gap-2">
                                <span class="text-sm font-medium text-foreground">${identity.providerDisplayName()}</span>
                                <span class="badge" data-variant="secondary">${localizer.localize("account.linkedIdentities.status.connected")}</span>
                            </div>
                            <div class="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
                                @if(identity.externalEmail() != null && !identity.externalEmail().isBlank())
                                    <span class="break-all">${identity.externalEmail()}</span>
                                @elseif(identity.externalUsername() != null && !identity.externalUsername().isBlank())
                                    <span class="font-mono break-all">${identity.externalUsername()}</span>
                                @endif
                                @if(identity.createdAt() != null)
                                    <span class="tabular-nums">${localizer.localize("account.linkedIdentities.linkedAt", timestampFormatter.format(identity.createdAt()))}</span>
                                @endif
                            </div>
                        </div>
                    </div>

                    @if(selfServiceAllowed)
                        @if(identity.canUnlink())
                            <form method="post"
                                  action="/realms/${realmName}/account/identities/${identity.id().toString()}/unlink"
                                  hx-post="/realms/${realmName}/account/identities/${identity.id().toString()}/unlink"
                                  hx-target="#account-linked-identities-section"
                                  hx-swap="outerHTML"
                                  hx-confirm="${localizer.text("account.linkedIdentities.confirm.unlink", identity.providerDisplayName())}"
                                  class="shrink-0">
                                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                                <button type="submit" class="btn" data-variant="outline">
                                    ${localizer.localize("account.linkedIdentities.action.unlink")}
                                </button>
                            </form>
                        @else
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="outline"
                                    disabled
                                    title="${localizer.text("account.linkedIdentities.error.lastAuthMethod")}">
                                ${localizer.localize("account.linkedIdentities.action.unlink")}
                            </button>
                        @endif
                    @endif
                </div>
            @endfor

            @if(selfServiceAllowed)
                @for(IdentityProvider provider : availableIdentityProviders)
                    <div class="p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <div class="flex items-center gap-3 min-w-0">
                            @template.tag.icon(name = provider.iconName(), className = "size-5 shrink-0 text-muted-foreground")
                            <div class="space-y-0.5 min-w-0">
                                <span class="text-sm font-medium text-foreground block">${provider.displayName()}</span>
                                <span class="text-xs text-muted-foreground block">${localizer.localize("account.linkedIdentities.status.notConnected")}</span>
                            </div>
                        </div>

                        <form method="post"
                              action="/realms/${realmName}/account/identities/${provider.id().toString()}/link"
                              hx-boost="false"
                              class="shrink-0">
                            <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                            <button type="submit" class="btn" data-variant="outline">
                                @template.tag.icon(name = "link-2", dataIcon = "inline-start")
                                <span>${localizer.localize("account.linkedIdentities.action.connect")}</span>
                            </button>
                        </form>
                    </div>
                @endfor
            @endif
        </div>
    @endif

    @if(selfServiceAllowed && hasAnyLastAuthGuard)
        <p class="text-xs text-muted-foreground">${localizer.localize("account.linkedIdentities.lastAuthMethodNote")}</p>
    @endif
</section>
