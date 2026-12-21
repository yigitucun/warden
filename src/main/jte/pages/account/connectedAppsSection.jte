@import java.util.List
@import com.yigitucun.warden.oauth2.application.UserConsentSummary
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String csrfParameterName
@param String csrfToken
@param List<UserConsentSummary> connectedApps = List.of()
@param String connectedAppsStatusMessage = null

<section id="account-connected-apps-section" class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.connectedApps.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("account.connectedApps.description")}</p>
    </div>

    @if(connectedAppsStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${localizer.localize("common.alert.statusTitle")}</h2>
            <section>${connectedAppsStatusMessage}</section>
        </div>
    @endif

    @if(connectedApps.isEmpty())
        <div class="rounded-lg border border-dashed p-8 text-center space-y-1">
            <p class="text-sm font-medium text-foreground">${localizer.localize("account.connectedApps.empty.title")}</p>
            <p class="text-xs text-muted-foreground">${localizer.localize("account.connectedApps.empty.description")}</p>
        </div>
    @else
        <div class="divide-y rounded-lg border">
            @for(UserConsentSummary app : connectedApps)
                <div class="p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div class="space-y-1.5 min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                            <span class="text-sm font-medium text-foreground truncate">
                                ${app.clientName() != null && !app.clientName().isBlank() ? app.clientName() : app.clientId()}
                            </span>
                            <span class="badge font-mono text-[10px]" data-variant="secondary">${app.clientId()}</span>
                        </div>
                        @if(!app.scopes().isEmpty())
                            <div class="flex flex-wrap items-center gap-1.5">
                                @for(String scope : app.scopes())
                                    <span class="badge font-mono text-[10px]" data-variant="outline">${scope}</span>
                                @endfor
                            </div>
                        @endif
                    </div>

                    <form method="post"
                          action="/realms/${realmName}/account/consents/${app.registeredClientId().toString()}/revoke"
                          hx-post="/realms/${realmName}/account/consents/${app.registeredClientId().toString()}/revoke"
                          hx-target="#account-connected-apps-section"
                          hx-swap="outerHTML"
                          hx-confirm="${localizer.text("account.connectedApps.confirm.revoke", app.clientName() != null && !app.clientName().isBlank() ? app.clientName() : app.clientId())}"
                          class="shrink-0">
                        <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                        <button type="submit" class="btn" data-variant="outline">
                            ${localizer.localize("account.connectedApps.action.revoke")}
                        </button>
                    </form>
                </div>
            @endfor
        </div>
        <p class="text-xs text-muted-foreground">${localizer.localize("account.connectedApps.note")}</p>
    @endif
</section>
