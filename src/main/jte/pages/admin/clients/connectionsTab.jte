@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.application.ClientConnectionCategorizer
@import com.yigitucun.warden.client.application.ClientConnectionCategorizer.CategorizedIdentityProviders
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

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/clients/" + client.id().toString();
    CategorizedIdentityProviders categorized = ClientConnectionCategorizer.categorize(connectionsView.identityProviders());
}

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
            <div class="p-4 sm:p-5">
                <label for="conn-password-enabled" class="flex">
                    <span class="field" data-orientation="horizontal">
                        <span class="min-w-0">
                            <strong id="conn-password-enabled-label" class="flex flex-wrap items-center gap-2">
                                @template.tag.icon(name = "key-round", className = "size-4 shrink-0 text-muted-foreground")
                                <span>${localizer.localize("admin.clients.connections.password.label")}</span>
                                @template.tag.statusBadge(variant = connectionsView.passwordEffectiveEnabled() ? "success" : "neutral", label = @`${connectionsView.passwordEffectiveEnabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`)
                            </strong>
                            <span id="conn-password-enabled-description" class="break-words">${localizer.localize("admin.clients.connections.password.description")}</span>
                        </span>
                        <input id="conn-password-enabled"
                               type="checkbox"
                               role="switch"
                               class="input"
                               name="passwordEnabled"
                               value="true"
                               checked="${connectionsView.passwordClientEnabled()}"
                               aria-labelledby="conn-password-enabled-label"
                               aria-describedby="conn-password-enabled-description" />
                    </span>
                </label>
            </div>
        </section>

        <section class="rounded-xl border border-border bg-card overflow-hidden">
            <div class="border-b border-border px-5 py-4 sm:px-6 space-y-1">
                <div class="flex flex-wrap items-center gap-2">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.connections.passwordless.title")}</h2>
                    @if(!connectionsView.passkeyRealmEnabled())
                        @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.clients.connections.badge.disabledInRealm")}`)
                    @endif
                </div>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.connections.passwordless.description")}</p>
            </div>
            @if(connectionsView.passkeyRealmEnabled())
                <div class="p-4 sm:p-5">
                    <input type="hidden" name="passkeyEditable" value="true">
                    <label for="conn-passkey-enabled" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="conn-passkey-enabled-label" class="flex flex-wrap items-center gap-2">
                                    @template.tag.icon(name = "keys", className = "size-4 shrink-0 text-muted-foreground")
                                    <span>${localizer.localize("admin.clients.connections.passkey.label")}</span>
                                    @template.tag.statusBadge(variant = connectionsView.passkeyEffectiveEnabled() ? "success" : "neutral", label = @`${connectionsView.passkeyEffectiveEnabled() ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`)
                                </strong>
                                <span id="conn-passkey-enabled-description" class="break-words">${localizer.localize("admin.clients.connections.passkey.description")}</span>
                            </span>
                            <input id="conn-passkey-enabled"
                                   type="checkbox"
                                   role="switch"
                                   class="input"
                                   name="passkeyEnabled"
                                   value="true"
                                   checked="${connectionsView.passkeyClientEnabled()}"
                                   aria-labelledby="conn-passkey-enabled-label"
                                   aria-describedby="conn-passkey-enabled-description" />
                        </span>
                    </label>
                </div>
            @else
                <div class="p-6">
                    @template.components.empty_state(
                        iconName = "keys",
                        title = localizer.text("admin.clients.connections.passwordless.realmDisabledTitle"),
                        description = localizer.text("admin.clients.connections.realmDisabledHint"),
                        bordered = false,
                        action = @`
                            <a href="/admin/realms/${realm.name()}" class="btn" data-variant="outline">
                                <span>${localizer.localize("admin.clients.connections.passwordless.openRealmSettings")}</span>
                            </a>
                        `
                    )
                </div>
            @endif
        </section>

        <section id="connections-social-section" class="rounded-xl border border-border bg-card overflow-hidden">
            <div class="border-b border-border px-5 py-4 sm:px-6 space-y-1">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.connections.social.title")}</h2>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.connections.social.description")}</p>
            </div>
            @if(categorized.social().isEmpty())
                <div class="p-6">
                    @template.components.empty_state(
                        iconName = "link-2",
                        title = localizer.text("admin.clients.connections.social.empty.title"),
                        description = localizer.text("admin.clients.connections.social.empty.description"),
                        bordered = false,
                        action = @`
                            <a href="/admin/realms/${realm.name()}/identity-providers" class="btn" data-variant="outline">
                                @template.tag.icon(name = "plus", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.clients.connections.idp.empty.action")}</span>
                            </a>
                        `
                    )
                </div>
            @else
                <div class="p-4 sm:p-5 space-y-2.5">
                    @for(ClientIdentityProviderConnectionView idpView : categorized.social())
                        !{String idpId = idpView.provider().id().toString();}
                        !{String inputId = "conn-idp-" + idpId;}
                        @if(idpView.realmEnabled())
                            <input type="hidden" name="submittedIdpIds" value="${idpId}">
                        @endif
                        <label for="${inputId}" class="flex" data-disabled="${!idpView.realmEnabled() ? "true" : null}">
                            <span class="field" data-orientation="horizontal">
                                <span class="min-w-0">
                                    <strong id="${inputId}-label" class="flex flex-wrap items-center gap-2 min-w-0">
                                        @template.tag.icon(name = idpView.provider().iconName(), className = "size-4 shrink-0")
                                        <span class="break-words">${idpView.provider().displayName()}</span>
                                        <code class="badge font-mono text-xs" data-variant="secondary">${idpView.provider().alias()}</code>
                                        <span class="badge font-mono text-xs" data-variant="outline">${idpView.provider().providerType().name()}</span>
                                        @if(!idpView.realmEnabled())
                                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.clients.connections.badge.disabledInRealm")}`)
                                        @elseif(!idpView.effectiveEnabled())
                                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                        @endif
                                    </strong>
                                    @if(!idpView.realmEnabled())
                                        <span id="${inputId}-description" class="break-words">${localizer.localize("admin.clients.connections.realmDisabledHint")}</span>
                                    @endif
                                </span>
                                @if(idpView.realmEnabled())
                                    <input id="${inputId}"
                                           type="checkbox"
                                           role="switch"
                                           class="input"
                                           name="enabledIdpIds"
                                           value="${idpId}"
                                           checked="${idpView.clientEnabled()}"
                                           aria-labelledby="${inputId}-label" />
                                @else
                                    <input id="${inputId}"
                                           type="checkbox"
                                           role="switch"
                                           class="input"
                                           checked="${idpView.clientEnabled()}"
                                           disabled
                                           aria-labelledby="${inputId}-label"
                                           aria-describedby="${inputId}-description" />
                                @endif
                            </span>
                        </label>
                    @endfor
                </div>
            @endif
        </section>

        <section id="connections-enterprise-section" class="rounded-xl border border-border bg-card overflow-hidden">
            <div class="border-b border-border px-5 py-4 sm:px-6 space-y-1">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.connections.enterprise.title")}</h2>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.connections.enterprise.description")}</p>
            </div>
            @if(categorized.enterprise().isEmpty())
                <div class="p-6">
                    @template.components.empty_state(
                        iconName = "shield",
                        title = localizer.text("admin.clients.connections.enterprise.empty.title"),
                        description = localizer.text("admin.clients.connections.enterprise.empty.description"),
                        bordered = false,
                        action = @`
                            <a href="/admin/realms/${realm.name()}/identity-providers" class="btn" data-variant="outline">
                                @template.tag.icon(name = "plus", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.clients.connections.idp.empty.action")}</span>
                            </a>
                        `
                    )
                </div>
            @else
                <div class="p-4 sm:p-5 space-y-2.5">
                    @for(ClientIdentityProviderConnectionView idpView : categorized.enterprise())
                        !{String idpId = idpView.provider().id().toString();}
                        !{String inputId = "conn-idp-" + idpId;}
                        @if(idpView.realmEnabled())
                            <input type="hidden" name="submittedIdpIds" value="${idpId}">
                        @endif
                        <label for="${inputId}" class="flex" data-disabled="${!idpView.realmEnabled() ? "true" : null}">
                            <span class="field" data-orientation="horizontal">
                                <span class="min-w-0">
                                    <strong id="${inputId}-label" class="flex flex-wrap items-center gap-2 min-w-0">
                                        @template.tag.icon(name = idpView.provider().iconName(), className = "size-4 shrink-0")
                                        <span class="break-words">${idpView.provider().displayName()}</span>
                                        <code class="badge font-mono text-xs" data-variant="secondary">${idpView.provider().alias()}</code>
                                        <span class="badge font-mono text-xs" data-variant="outline">${idpView.provider().providerType().name()}</span>
                                        @if(!idpView.realmEnabled())
                                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.clients.connections.badge.disabledInRealm")}`)
                                        @elseif(!idpView.effectiveEnabled())
                                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                        @endif
                                    </strong>
                                    @if(!idpView.realmEnabled())
                                        <span id="${inputId}-description" class="break-words">${localizer.localize("admin.clients.connections.realmDisabledHint")}</span>
                                    @endif
                                </span>
                                @if(idpView.realmEnabled())
                                    <input id="${inputId}"
                                           type="checkbox"
                                           role="switch"
                                           class="input"
                                           name="enabledIdpIds"
                                           value="${idpId}"
                                           checked="${idpView.clientEnabled()}"
                                           aria-labelledby="${inputId}-label" />
                                @else
                                    <input id="${inputId}"
                                           type="checkbox"
                                           role="switch"
                                           class="input"
                                           checked="${idpView.clientEnabled()}"
                                           disabled
                                           aria-labelledby="${inputId}-label"
                                           aria-describedby="${inputId}-description" />
                                @endif
                            </span>
                        </label>
                    @endfor
                </div>
            @endif
        </section>

        <div class="flex items-center justify-end gap-2">
            <button type="submit" class="btn" data-variant="primary">
                ${localizer.localize("common.save")}
            </button>
        </div>
    </form>
</div>
