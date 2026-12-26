@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.ClientConnectionType
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.organization.application.OrganizationConnectionsView
@import com.yigitucun.warden.organization.application.OrganizationConnectionsView.OrganizationIdpConnectionView
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param OrganizationConnectionsView connectionsView

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId();
}

<div class="space-y-6">
    @if(!connectionsView.hasAnyEffectiveConnection())
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-triangle")
            <h2>${localizer.localize("admin.organizations.connections.failClosed.title")}</h2>
            <section>${localizer.localize("admin.organizations.connections.failClosed.description")}</section>
        </div>
    @else
        <div role="status" class="alert">
            @template.tag.icon(name = "info")
            <h2>${localizer.localize("admin.organizations.connections.scopeNote.title")}</h2>
            <section>${localizer.localize("admin.organizations.connections.scopeNote.description")}</section>
        </div>
    @endif

    <section class="rounded-xl border border-border bg-card overflow-hidden">
        <div class="border-b border-border px-5 py-4 sm:px-6 space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.connections.builtIn.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.connections.builtIn.description")}</p>
        </div>
        <div class="p-4 sm:p-5 space-y-3">
            <div class="rounded-lg border border-border bg-background p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div class="flex items-start gap-3 min-w-0">
                    @template.tag.icon(name = "key-round", className = "size-5 shrink-0 text-muted-foreground mt-0.5")
                    <div class="space-y-0.5 min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                            <span class="text-sm font-medium text-foreground">${localizer.localize("admin.organizations.connections.password.title")}</span>
                            @if(connectionsView.passwordEffectiveEnabled())
                                @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                            @elseif(connectionsView.passwordConfigured())
                                @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                            @else
                                @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.organizations.connections.notAdded")}`)
                            @endif
                        </div>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.connections.password.description")}</p>
                    </div>
                </div>
                <div class="flex items-center gap-2 shrink-0">
                    @if(connectionsView.passwordConfigured())
                        <form method="post" action="${baseUrl}/connections/${connectionsView.passwordConnectionId().toString()}/toggle" class="inline-flex items-center gap-2">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <label for="org-conn-password-switch" class="sr-only">${localizer.localize("admin.organizations.connections.password.title")}</label>
                            <input id="org-conn-password-switch"
                                   type="checkbox"
                                   role="switch"
                                   class="input"
                                   name="enabled"
                                   value="true"
                                   checked="${connectionsView.passwordEnabled()}"
                                   data-auto-submit="true" />
                            <button type="submit" class="btn" data-variant="outline" data-size="sm">${localizer.localize("common.save")}</button>
                        </form>
                        <form method="post"
                              action="${baseUrl}/connections/${connectionsView.passwordConnectionId().toString()}/delete"
                              data-confirm-title="${localizer.text("admin.organizations.connections.confirm.removeTitle")}"
                              data-confirm-message="${localizer.text("admin.organizations.connections.confirm.remove", localizer.text("admin.organizations.connections.password.title"))}"
                              data-confirm-label="${localizer.text("common.remove")}">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <button type="submit" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.remove")}">
                                @template.tag.icon(name = "trash", className = "size-4 shrink-0 text-destructive")
                            </button>
                        </form>
                    @else
                        <form method="post" action="${baseUrl}/connections">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <input type="hidden" name="connectionType" value="${ClientConnectionType.PASSWORD.name()}">
                            <input type="hidden" name="enabled" value="true">
                            <button type="submit" class="btn" data-variant="outline" data-size="sm">
                                @template.tag.icon(name = "plus", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                                <span>${localizer.localize("admin.organizations.connections.action.add")}</span>
                            </button>
                        </form>
                    @endif
                </div>
            </div>

            !{boolean passkeyDisabledInRealm = !connectionsView.passkeyRealmEnabled();}
            <div class="rounded-lg border border-border bg-background p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div class="flex items-start gap-3 min-w-0">
                    @template.tag.icon(name = "keys", className = "size-5 shrink-0 text-muted-foreground mt-0.5")
                    <div class="space-y-0.5 min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                            <span class="text-sm font-medium text-foreground">${localizer.localize("admin.organizations.connections.passkey.title")}</span>
                            @if(passkeyDisabledInRealm)
                                @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.clients.connections.badge.disabledInRealm")}`)
                            @elseif(connectionsView.passkeyEffectiveEnabled())
                                @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                            @elseif(connectionsView.passkeyConfigured())
                                @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                            @else
                                @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.organizations.connections.notAdded")}`)
                            @endif
                        </div>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.connections.passkey.description")}</p>
                        @if(passkeyDisabledInRealm)
                            <p class="text-xs text-muted-foreground">
                                @if(connectionsView.passkeyConfigured() && connectionsView.passkeyEnabled())
                                    ${localizer.localize("admin.organizations.connections.staleEnabledHint")}
                                @else
                                    ${localizer.localize("admin.organizations.connections.disabledInRealmHint")}
                                @endif
                                <a href="/admin/realms/${realm.name()}" class="underline underline-offset-4 hover:text-foreground ms-1">
                                    ${localizer.localize("admin.clients.connections.passwordless.openRealmSettings")}
                                </a>
                            </p>
                        @endif
                    </div>
                </div>
                <div class="flex items-center gap-2 shrink-0">
                    @if(connectionsView.passkeyConfigured())
                        @if(passkeyDisabledInRealm && !connectionsView.passkeyEnabled())
                            <div class="inline-flex items-center gap-2">
                                <label for="org-conn-passkey-switch" class="sr-only">${localizer.localize("admin.organizations.connections.passkey.title")}</label>
                                <input id="org-conn-passkey-switch"
                                       type="checkbox"
                                       role="switch"
                                       class="input"
                                       disabled />
                                <button type="button" class="btn" data-variant="outline" data-size="sm" disabled>${localizer.localize("common.save")}</button>
                            </div>
                        @else
                            <form method="post" action="${baseUrl}/connections/${connectionsView.passkeyConnectionId().toString()}/toggle" class="inline-flex items-center gap-2">
                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                <label for="org-conn-passkey-switch" class="sr-only">${localizer.localize("admin.organizations.connections.passkey.title")}</label>
                                <input id="org-conn-passkey-switch"
                                       type="checkbox"
                                       role="switch"
                                       class="input"
                                       name="enabled"
                                       value="true"
                                       checked="${connectionsView.passkeyEnabled()}"
                                       data-auto-submit="true" />
                                <button type="submit" class="btn" data-variant="outline" data-size="sm">${localizer.localize("common.save")}</button>
                            </form>
                        @endif
                        <form method="post"
                              action="${baseUrl}/connections/${connectionsView.passkeyConnectionId().toString()}/delete"
                              data-confirm-title="${localizer.text("admin.organizations.connections.confirm.removeTitle")}"
                              data-confirm-message="${localizer.text("admin.organizations.connections.confirm.remove", localizer.text("admin.organizations.connections.passkey.title"))}"
                              data-confirm-label="${localizer.text("common.remove")}">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <button type="submit" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.remove")}">
                                @template.tag.icon(name = "trash", className = "size-4 shrink-0 text-destructive")
                            </button>
                        </form>
                    @elseif(passkeyDisabledInRealm)
                        <button type="button" class="btn" data-variant="outline" data-size="sm" disabled>
                            @template.tag.icon(name = "plus", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                            <span>${localizer.localize("admin.organizations.connections.action.add")}</span>
                        </button>
                    @else
                        <form method="post" action="${baseUrl}/connections">
                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                            <input type="hidden" name="connectionType" value="${ClientConnectionType.PASSKEY.name()}">
                            <input type="hidden" name="enabled" value="true">
                            <button type="submit" class="btn" data-variant="outline" data-size="sm">
                                @template.tag.icon(name = "plus", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                                <span>${localizer.localize("admin.organizations.connections.action.add")}</span>
                            </button>
                        </form>
                    @endif
                </div>
            </div>
        </div>
    </section>

    <section class="rounded-xl border border-border bg-card overflow-hidden">
        <div class="border-b border-border px-5 py-4 sm:px-6 space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.connections.idp.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.connections.idp.description")}</p>
        </div>

        @if(connectionsView.identityProviders().isEmpty() && connectionsView.availableIdentityProviders().isEmpty())
            <div class="p-6">
                @template.components.empty_state(
                    iconName = "link-2",
                    title = localizer.text("admin.organizations.connections.idp.empty.title"),
                    description = localizer.text("admin.organizations.connections.idp.empty.description"),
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
            <div class="p-4 sm:p-5 space-y-3">
                @for(OrganizationIdpConnectionView idpView : connectionsView.identityProviders())
                    !{String connId = idpView.connectionId().toString();}
                    !{IdentityProvider idp = idpView.identityProvider();}
                    !{boolean idpDisabledInRealm = !idpView.realmEnabled();}
                    <div class="rounded-lg border border-border bg-background p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <div class="flex items-start gap-3 min-w-0">
                            @template.tag.icon(name = idp.iconName(), className = "size-5 shrink-0 mt-0.5")
                            <div class="space-y-0.5 min-w-0">
                                <div class="flex flex-wrap items-center gap-2">
                                    <span class="text-sm font-medium text-foreground truncate">${idp.displayName()}</span>
                                    <code class="badge font-mono text-xs" data-variant="secondary">${idp.alias()}</code>
                                    @if(idpDisabledInRealm)
                                        @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.clients.connections.badge.disabledInRealm")}`)
                                    @elseif(idpView.effectiveEnabled())
                                        @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                                    @else
                                        @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                    @endif
                                </div>
                                <p class="text-xs text-muted-foreground font-mono">${idp.providerType().name()}</p>
                                @if(idpDisabledInRealm)
                                    <p class="text-xs text-muted-foreground">
                                        @if(idpView.enabled())
                                            ${localizer.localize("admin.organizations.connections.staleEnabledHint")}
                                        @else
                                            ${localizer.localize("admin.organizations.connections.disabledInRealmHint")}
                                        @endif
                                        <a href="/admin/realms/${realm.name()}/identity-providers" class="underline underline-offset-4 hover:text-foreground ms-1">
                                            ${localizer.localize("admin.organizations.connections.openIdpSettings")}
                                        </a>
                                    </p>
                                @endif
                            </div>
                        </div>
                        <div class="flex items-center gap-2 shrink-0">
                            @if(idpDisabledInRealm && !idpView.enabled())
                                <div class="inline-flex items-center gap-2">
                                    <label for="org-conn-idp-${connId}" class="sr-only">${idp.displayName()}</label>
                                    <input id="org-conn-idp-${connId}"
                                           type="checkbox"
                                           role="switch"
                                           class="input"
                                           disabled />
                                    <button type="button" class="btn" data-variant="outline" data-size="sm" disabled>${localizer.localize("common.save")}</button>
                                </div>
                            @else
                                <form method="post" action="${baseUrl}/connections/${connId}/toggle" class="inline-flex items-center gap-2">
                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                    <label for="org-conn-idp-${connId}" class="sr-only">${idp.displayName()}</label>
                                    <input id="org-conn-idp-${connId}"
                                           type="checkbox"
                                           role="switch"
                                           class="input"
                                           name="enabled"
                                           value="true"
                                           checked="${idpView.enabled()}"
                                           data-auto-submit="true" />
                                    <button type="submit" class="btn" data-variant="outline" data-size="sm">${localizer.localize("common.save")}</button>
                                </form>
                            @endif
                            <form method="post"
                                  action="${baseUrl}/connections/${connId}/delete"
                                  data-confirm-title="${localizer.text("admin.organizations.connections.confirm.removeTitle")}"
                                  data-confirm-message="${localizer.text("admin.organizations.connections.confirm.remove", idp.displayName())}"
                                  data-confirm-label="${localizer.text("common.remove")}">
                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                <button type="submit" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.remove")} ${idp.displayName()}">
                                    @template.tag.icon(name = "trash", className = "size-4 shrink-0 text-destructive")
                                </button>
                            </form>
                        </div>
                    </div>
                @endfor

                @if(!connectionsView.availableIdentityProviders().isEmpty())
                    <div class="border-t pt-4 space-y-2.5">
                        <p class="text-xs font-medium uppercase tracking-wider text-muted-foreground">${localizer.localize("admin.organizations.connections.idp.available")}</p>
                        @for(IdentityProvider available : connectionsView.availableIdentityProviders())
                            <div class="rounded-lg border border-dashed border-border p-3.5 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                                <div class="space-y-0.5 min-w-0">
                                    <div class="flex flex-wrap items-center gap-2.5 min-w-0">
                                        @template.tag.icon(name = available.iconName(), className = "size-4 shrink-0")
                                        <span class="text-sm font-medium text-foreground truncate">${available.displayName()}</span>
                                        <code class="badge font-mono text-xs" data-variant="secondary">${available.alias()}</code>
                                        @if(!available.enabled())
                                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.clients.connections.badge.disabledInRealm")}`)
                                        @endif
                                    </div>
                                    @if(!available.enabled())
                                        <p class="text-xs text-muted-foreground">
                                            ${localizer.localize("admin.organizations.connections.disabledInRealmHint")}
                                            <a href="/admin/realms/${realm.name()}/identity-providers" class="underline underline-offset-4 hover:text-foreground ms-1">
                                                ${localizer.localize("admin.organizations.connections.openIdpSettings")}
                                            </a>
                                        </p>
                                    @endif
                                </div>
                                @if(!available.enabled())
                                    <button type="button" class="btn shrink-0" data-variant="outline" data-size="sm" disabled>
                                        @template.tag.icon(name = "plus", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                                        <span>${localizer.localize("admin.organizations.connections.action.add")}</span>
                                    </button>
                                @else
                                    <form method="post" action="${baseUrl}/connections" class="shrink-0">
                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                        <input type="hidden" name="connectionType" value="${ClientConnectionType.IDP.name()}">
                                        <input type="hidden" name="idpId" value="${available.id().toString()}">
                                        <input type="hidden" name="enabled" value="true">
                                        <button type="submit" class="btn" data-variant="outline" data-size="sm">
                                            @template.tag.icon(name = "plus", dataIcon = "inline-start", className = "size-3.5 shrink-0")
                                            <span>${localizer.localize("admin.organizations.connections.action.add")}</span>
                                        </button>
                                    </form>
                                @endif
                            </div>
                        @endfor
                    </div>
                @endif
            </div>
        @endif
    </section>
</div>
