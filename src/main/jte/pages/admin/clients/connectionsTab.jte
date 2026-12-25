@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.application.ClientConnectionsView
@import com.yigitucun.warden.client.application.ClientConnectionsView.ClientIdentityProviderConnectionView
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param ClientConnectionsView connectionsView
@param String connectionsErrorMessage = null
@param String connectionsStatusMessage = null

!{String baseUrl = "/admin/realms/" + realm.name() + "/clients/" + client.id().toString();}

<div id="client-connections-section" class="space-y-6">
    <div role="status" class="alert">
        @template.tag.icon(name = "info")
        <h2>${localizer.localize("admin.clients.connections.scopeNote.title")}</h2>
        <section>${localizer.localize("admin.clients.connections.scopeNote.description")}</section>
    </div>

    @if(connectionsErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${connectionsErrorMessage}</section>
        </div>
    @endif

    @if(connectionsStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${connectionsStatusMessage}</section>
        </div>
    @endif

    <form method="post"
          action="${baseUrl}/connections"
          hx-post="${baseUrl}/connections"
          hx-target="#client-connections-section"
          hx-swap="outerHTML"
          hx-disinherit="hx-target hx-swap"
          class="space-y-6">
        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

        <section class="rounded-xl border border-border bg-card overflow-hidden">
            <div class="border-b border-border px-5 py-4 sm:px-6 space-y-1">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.connections.database.title")}</h2>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.connections.database.description")}</p>
            </div>
            <div class="divide-y divide-border">
                <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between px-5 py-4 sm:px-6 min-w-0">
                    <div class="flex items-start gap-3 min-w-0">
                        <div class="mt-0.5 text-muted-foreground shrink-0">
                            @template.tag.icon(name = "key-round")
                        </div>
                        <div class="space-y-1 min-w-0">
                            <div class="flex flex-wrap items-center gap-2">
                                <label for="conn-password-enabled" class="text-sm font-medium text-foreground cursor-pointer">
                                    ${localizer.localize("admin.clients.connections.password.label")}
                                </label>
                                <span class="badge" data-variant="${connectionsView.passwordEffectiveEnabled() ? "outline" : "secondary"}">
                                    ${connectionsView.passwordEffectiveEnabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}
                                </span>
                            </div>
                            <p class="text-xs text-muted-foreground break-words">
                                ${localizer.localize("admin.clients.connections.password.description")}
                            </p>
                        </div>
                    </div>
                    <label for="conn-password-enabled" class="inline-flex items-center gap-2 shrink-0 cursor-pointer">
                        <input id="conn-password-enabled"
                               type="checkbox"
                               role="switch"
                               class="input shrink-0"
                               name="passwordEnabled"
                               value="true"
                               checked="${connectionsView.passwordClientEnabled()}"
                               aria-label="${localizer.text("admin.clients.connections.password.label")}">
                    </label>
                </div>
            </div>
        </section>

        <section class="rounded-xl border border-border bg-card overflow-hidden">
            <div class="border-b border-border px-5 py-4 sm:px-6 space-y-1">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.connections.passwordless.title")}</h2>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.connections.passwordless.description")}</p>
            </div>
            <div class="divide-y divide-border">
                <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between px-5 py-4 sm:px-6 min-w-0">
                    <div class="flex items-start gap-3 min-w-0">
                        <div class="mt-0.5 text-muted-foreground shrink-0">
                            @template.tag.icon(name = "keys")
                        </div>
                        <div class="space-y-1 min-w-0">
                            <div class="flex flex-wrap items-center gap-2">
                                <label for="conn-passkey-enabled" class="text-sm font-medium text-foreground ${connectionsView.passkeyRealmEnabled() ? "cursor-pointer" : "text-muted-foreground"}">
                                    ${localizer.localize("admin.clients.connections.passkey.label")}
                                </label>
                                @if(!connectionsView.passkeyRealmEnabled())
                                    <span class="badge" data-variant="secondary">${localizer.localize("admin.clients.connections.badge.disabledInRealm")}</span>
                                @else
                                    <span class="badge" data-variant="${connectionsView.passkeyEffectiveEnabled() ? "outline" : "secondary"}">
                                        ${connectionsView.passkeyEffectiveEnabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}
                                    </span>
                                @endif
                            </div>
                            <p class="text-xs text-muted-foreground break-words">
                                ${localizer.localize("admin.clients.connections.passkey.description")}
                            </p>
                            @if(!connectionsView.passkeyRealmEnabled())
                                <p class="text-xs text-muted-foreground break-words">
                                    ${localizer.localize("admin.clients.connections.realmDisabledHint")}
                                </p>
                            @endif
                        </div>
                    </div>
                    @if(connectionsView.passkeyRealmEnabled())
                        <input type="hidden" name="passkeyEditable" value="true">
                        <label for="conn-passkey-enabled" class="inline-flex items-center gap-2 shrink-0 cursor-pointer">
                            <input id="conn-passkey-enabled"
                                   type="checkbox"
                                   role="switch"
                                   class="input shrink-0"
                                   name="passkeyEnabled"
                                   value="true"
                                   checked="${connectionsView.passkeyClientEnabled()}"
                                   aria-label="${localizer.text("admin.clients.connections.passkey.label")}">
                        </label>
                    @else
                        <label for="conn-passkey-enabled" class="inline-flex items-center gap-2 shrink-0">
                            <input id="conn-passkey-enabled"
                                   type="checkbox"
                                   role="switch"
                                   class="input shrink-0"
                                   checked="${connectionsView.passkeyClientEnabled()}"
                                   disabled
                                   aria-label="${localizer.text("admin.clients.connections.passkey.label")}">
                        </label>
                    @endif
                </div>
            </div>
        </section>

        @if(connectionsView.identityProviders().isEmpty())
            @template.components.empty_state(
                iconName = "link-2",
                title = localizer.text("admin.clients.connections.idp.empty.title"),
                description = localizer.text("admin.clients.connections.idp.empty.description"),
                action = @`
                    <a href="/admin/realms/${realm.name()}/identity-providers" class="btn" data-variant="outline">
                        @template.tag.icon(name = "plus", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.clients.connections.idp.empty.action")}</span>
                    </a>
                `
            )
        @else
            <section class="rounded-xl border border-border bg-card overflow-hidden">
                <div class="border-b border-border px-5 py-4 sm:px-6 space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.connections.idp.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.connections.idp.description")}</p>
                </div>
                <div class="divide-y divide-border">
                    @for(ClientIdentityProviderConnectionView idpView : connectionsView.identityProviders())
                        !{String idpId = idpView.provider().id().toString();}
                        !{String inputId = "conn-idp-" + idpId;}
                        <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between px-5 py-4 sm:px-6 min-w-0">
                            <div class="flex items-start gap-3 min-w-0">
                                <div class="mt-0.5 shrink-0">
                                    @template.tag.icon(name = idpView.provider().iconName())
                                </div>
                                <div class="space-y-1 min-w-0">
                                    <div class="flex flex-wrap items-center gap-2 min-w-0">
                                        <label for="${inputId}" class="text-sm font-medium break-words ${idpView.realmEnabled() ? "text-foreground cursor-pointer" : "text-muted-foreground"}">
                                            ${idpView.provider().displayName()}
                                        </label>
                                        <code class="badge font-mono text-xs" data-variant="secondary">${idpView.provider().alias()}</code>
                                        <span class="badge font-mono text-xs" data-variant="outline">${idpView.provider().providerType().name()}</span>
                                        @if(!idpView.realmEnabled())
                                            <span class="badge" data-variant="secondary">${localizer.localize("admin.clients.connections.badge.disabledInRealm")}</span>
                                        @elseif(!idpView.effectiveEnabled())
                                            <span class="badge" data-variant="secondary">${localizer.localize("common.disabled")}</span>
                                        @endif
                                    </div>
                                    @if(!idpView.realmEnabled())
                                        <p class="text-xs text-muted-foreground break-words">
                                            ${localizer.localize("admin.clients.connections.realmDisabledHint")}
                                        </p>
                                    @endif
                                </div>
                            </div>
                            @if(idpView.realmEnabled())
                                <input type="hidden" name="submittedIdpIds" value="${idpId}">
                                <label for="${inputId}" class="inline-flex items-center gap-2 shrink-0 cursor-pointer">
                                    <input id="${inputId}"
                                           type="checkbox"
                                           role="switch"
                                           class="input shrink-0"
                                           name="enabledIdpIds"
                                           value="${idpId}"
                                           checked="${idpView.clientEnabled()}"
                                           aria-label="${idpView.provider().displayName()}">
                                </label>
                            @else
                                <label for="${inputId}" class="inline-flex items-center gap-2 shrink-0">
                                    <input id="${inputId}"
                                           type="checkbox"
                                           role="switch"
                                           class="input shrink-0"
                                           checked="${idpView.clientEnabled()}"
                                           disabled
                                           aria-label="${idpView.provider().displayName()}">
                                </label>
                            @endif
                        </div>
                    @endfor
                </div>
            </section>
        @endif

        <div class="flex items-center justify-end gap-2">
            <button type="submit" class="btn" data-variant="primary">
                ${localizer.localize("common.save")}
            </button>
        </div>
    </form>
</div>
