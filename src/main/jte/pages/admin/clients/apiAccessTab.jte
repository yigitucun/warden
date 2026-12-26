@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.resourceserver.application.ClientApiAccessView
@import com.yigitucun.warden.resourceserver.domain.ResourceServer
@import com.yigitucun.warden.resourceserver.domain.ResourceServerScope
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param List<ClientApiAccessView> apiAccessViews = List.of()
@param String apiAccessErrorMessage = null
@param String openApiAccessModalId = null

!{String baseUrl = "/admin/realms/" + realm.name() + "/clients/" + client.id().toString();}

<div id="client-api-access-section" class="space-y-6">
    @if(apiAccessViews.isEmpty())
        @template.components.empty_state(
            iconName = "server",
            title = localizer.text("admin.clients.apiAccess.empty.title"),
            description = localizer.text("admin.clients.apiAccess.empty.description"),
            action = @`
                <a href="/admin/realms/${realm.name()}/apis" class="btn" data-variant="outline">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.clients.apiAccess.empty.action")}</span>
                </a>
            `
        )
    @else
        <section class="rounded-xl border bg-card overflow-hidden">
            <div class="border-b px-5 py-4 sm:px-6 space-y-1">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.apiAccess.title")}</h2>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.apiAccess.description")}</p>
            </div>

            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.clients.apiAccess.table.api")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.clients.apiAccess.table.userDelegated")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.clients.apiAccess.table.clientM2m")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(ClientApiAccessView view : apiAccessViews)
                            !{ResourceServer rs = view.resourceServer();}
                            !{String rsId = rs.id().toString();}
                            !{int totalScopes = view.definedScopes().size();}
                            !{int userPct = view.userDelegatedProgressPercent();}
                            !{int m2mPct = view.clientM2mProgressPercent();}
                            <tr id="client-api-row-${rsId}">
                                <td class="text-left align-middle">
                                    <div class="flex flex-col gap-1 min-w-0">
                                        <div class="flex flex-wrap items-center gap-2">
                                            <a href="/admin/realms/${realm.name()}/apis/${rsId}" class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs">
                                                ${rs.name()}
                                            </a>
                                            @if(!rs.enabled())
                                                @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                            @endif
                                        </div>
                                        <div class="inline-flex items-center gap-1 min-w-0 max-w-full">
                                            <code class="badge font-mono text-xs inline-block max-w-[18rem] truncate text-left" data-variant="secondary" title="${rs.identifier()}">${rs.identifier()}</code>
                                            <button type="button"
                                                    class="btn shrink-0"
                                                    data-variant="ghost"
                                                    data-size="icon-sm"
                                                    data-copy-value="${rs.identifier()}"
                                                    data-copied-label="${localizer.text("common.copied")}"
                                                    aria-label="${localizer.text("common.copy")} ${rs.identifier()}"
                                                    title="${localizer.text("common.copy")}">
                                                @template.tag.icon(name = "copy", className = "size-3.5 shrink-0")
                                            </button>
                                        </div>
                                    </div>
                                </td>
                                <td class="text-left align-middle">
                                    @if(!view.userDelegatedSupported())
                                        <span class="text-xs text-muted-foreground">${localizer.localize("admin.clients.apiAccess.channel.requiresAuthCode")}</span>
                                    @elseif(!view.userDelegatedEnabled())
                                        @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                    @elseif(totalScopes == 0)
                                        @template.tag.statusBadge(variant = "warning", label = @`${localizer.localize("admin.clients.apiAccess.channel.enabledNoScopes")}`)
                                    @else
                                        <div class="space-y-1.5 min-w-[9rem]">
                                            <div class="progress w-28"
                                                 role="progressbar"
                                                 aria-valuenow="${userPct}"
                                                 aria-valuemin="0"
                                                 aria-valuemax="100"
                                                 aria-label="${localizer.text("admin.clients.apiAccess.table.userDelegated")}">
                                                <span class="block" style="width: ${userPct}%"></span>
                                            </div>
                                            <p class="text-xs text-muted-foreground tabular-nums">
                                                ${localizer.localize("admin.clients.apiAccess.scopesCount", view.userDelegatedScopes().size(), totalScopes)}
                                            </p>
                                        </div>
                                    @endif
                                </td>
                                <td class="text-left align-middle">
                                    @if(!view.clientM2mSupported())
                                        <span class="text-xs text-muted-foreground">${localizer.localize("admin.clients.apiAccess.channel.requiresClientCredentials")}</span>
                                    @elseif(!view.clientM2mEnabled())
                                        @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                    @elseif(totalScopes == 0)
                                        @template.tag.statusBadge(variant = "warning", label = @`${localizer.localize("admin.clients.apiAccess.channel.enabledNoScopes")}`)
                                    @else
                                        <div class="space-y-1.5 min-w-[9rem]">
                                            <div class="progress w-28"
                                                 role="progressbar"
                                                 aria-valuenow="${m2mPct}"
                                                 aria-valuemin="0"
                                                 aria-valuemax="100"
                                                 aria-label="${localizer.text("admin.clients.apiAccess.table.clientM2m")}">
                                                <span class="block" style="width: ${m2mPct}%"></span>
                                            </div>
                                            <p class="text-xs text-muted-foreground tabular-nums">
                                                ${localizer.localize("admin.clients.apiAccess.scopesCount", view.clientM2mScopes().size(), totalScopes)}
                                            </p>
                                        </div>
                                    @endif
                                </td>
                                <td class="text-right align-middle whitespace-nowrap">
                                    <button type="button"
                                            class="btn"
                                            data-variant="outline"
                                            data-dialog-open="edit-api-access-dialog-${rsId}">
                                        ${localizer.localize("common.edit")}
                                    </button>
                                </td>
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>
        </section>

        @for(ClientApiAccessView view : apiAccessViews)
            !{ResourceServer rs = view.resourceServer();}
            !{String rsId = rs.id().toString();}
            !{boolean autoOpen = rsId.equals(openApiAccessModalId);}
            <dialog id="edit-api-access-dialog-${rsId}"
                    class="dialog"
                    aria-labelledby="edit-api-access-title-${rsId}"
                    aria-describedby="edit-api-access-desc-${rsId}"
                    data-auto-open-dialog="${autoOpen ? "true" : null}"
                    data-reset-on-close="true"
                    data-reset-form-on-close="true">
                <div class="sm:max-w-xl">
                    <header>
                        <h2 id="edit-api-access-title-${rsId}">${localizer.localize("admin.clients.apiAccess.modal.title", rs.name())}</h2>
                        <p id="edit-api-access-desc-${rsId}" class="font-mono text-xs">${rs.identifier()}</p>
                    </header>
                    <section class="overflow-y-auto">
                        <form id="edit-api-access-form-${rsId}"
                              method="post"
                              action="${baseUrl}/api-access/${rsId}"
                              hx-post="${baseUrl}/api-access/${rsId}"
                              hx-target="#client-api-access-section"
                              hx-swap="outerHTML"
                              hx-disinherit="hx-target hx-swap"
                              class="space-y-5">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                        @if(autoOpen && apiAccessErrorMessage != null)
                            <div role="alert" class="alert" data-variant="destructive" data-dialog-error="true">
                                @template.tag.icon(name = "alert-circle")
                                <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                                <section>${apiAccessErrorMessage}</section>
                            </div>
                        @endif

                        <div class="space-y-3" data-api-scope-group>
                            <div class="flex items-start justify-between gap-3">
                                <div class="space-y-0.5 min-w-0">
                                    <p class="text-sm font-medium text-foreground">${localizer.localize("admin.clients.apiAccess.table.userDelegated")}</p>
                                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.apiAccess.channel.userDelegatedHelp")}</p>
                                </div>
                                @if(view.userDelegatedSupported())
                                    <label class="flex items-center gap-2 shrink-0 text-sm">
                                        <input type="checkbox"
                                               class="input"
                                               name="userDelegatedEnabled"
                                               value="true"
                                               checked="${view.userDelegatedEnabled()}"
                                               data-api-channel-toggle="user-${rsId}">
                                        <span>${localizer.localize("common.enabled")}</span>
                                    </label>
                                @endif
                            </div>

                            @if(!view.userDelegatedSupported())
                                <p class="rounded-lg border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
                                    ${localizer.localize("admin.clients.apiAccess.channel.requiresAuthCode")}
                                </p>
                            @elseif(view.definedScopes().isEmpty())
                                <p class="text-xs text-muted-foreground">
                                    ${localizer.localize("admin.clients.apiAccess.channel.noScopesDefined")}
                                </p>
                            @else
                                <div data-api-channel-panel="user-${rsId}"
                                     class="space-y-2 ${view.userDelegatedEnabled() ? "" : "opacity-50"}">
                                    @if(view.definedScopes().size() > 5)
                                        <div class="input-group h-8 w-full">
                                            @template.tag.icon(name = "search", className = "size-3.5 shrink-0 text-muted-foreground")
                                            <input type="search"
                                                   autocomplete="off"
                                                   data-api-scope-search
                                                   placeholder="${localizer.text("admin.clients.apiAccess.modal.filterScopes")}"
                                                   aria-label="${localizer.text("admin.clients.apiAccess.modal.filterScopes")}"
                                                   class="text-xs">
                                        </div>
                                    @endif
                                    <div class="max-h-44 overflow-y-auto rounded-lg border divide-y divide-border">
                                        @for(ResourceServerScope scope : view.definedScopes())
                                            <label class="flex items-start gap-2.5 px-3 py-2 text-sm hover:bg-muted/40"
                                                   data-api-scope-item
                                                   data-scope-search="${scope.name()} ${scope.description() != null ? scope.description() : ""}">
                                                <input type="checkbox"
                                                       class="input shrink-0 mt-0.5"
                                                       name="userDelegatedScopes"
                                                       value="${scope.name()}"
                                                       checked="${view.userDelegatedScopes().contains(scope.name())}">
                                                <span class="min-w-0">
                                                    <span class="block font-mono text-xs font-medium text-foreground break-all">${scope.name()}</span>
                                                    @if(scope.description() != null && !scope.description().isBlank())
                                                        <span class="block text-xs text-muted-foreground break-words">${scope.description()}</span>
                                                    @endif
                                                </span>
                                            </label>
                                        @endfor
                                    </div>
                                    <p class="hidden text-xs text-muted-foreground" data-api-scope-empty>${localizer.localize("admin.clients.apiAccess.modal.noMatchingScopes")}</p>
                                </div>
                            @endif
                        </div>

                        <hr class="border-border" />

                        <div class="space-y-3" data-api-scope-group>
                            <div class="flex items-start justify-between gap-3">
                                <div class="space-y-0.5 min-w-0">
                                    <p class="text-sm font-medium text-foreground">${localizer.localize("admin.clients.apiAccess.table.clientM2m")}</p>
                                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.apiAccess.channel.clientM2mHelp")}</p>
                                </div>
                                @if(view.clientM2mSupported())
                                    <label class="flex items-center gap-2 shrink-0 text-sm">
                                        <input type="checkbox"
                                               class="input"
                                               name="clientM2mEnabled"
                                               value="true"
                                               checked="${view.clientM2mEnabled()}"
                                               data-api-channel-toggle="m2m-${rsId}">
                                        <span>${localizer.localize("common.enabled")}</span>
                                    </label>
                                @endif
                            </div>

                            @if(!view.clientM2mSupported())
                                <p class="rounded-lg border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
                                    ${localizer.localize("admin.clients.apiAccess.channel.requiresClientCredentials")}
                                </p>
                            @elseif(view.definedScopes().isEmpty())
                                <p class="text-xs text-muted-foreground">
                                    ${localizer.localize("admin.clients.apiAccess.channel.noScopesDefined")}
                                </p>
                            @else
                                <div data-api-channel-panel="m2m-${rsId}"
                                     class="space-y-2 ${view.clientM2mEnabled() ? "" : "opacity-50"}">
                                    @if(view.definedScopes().size() > 5)
                                        <div class="input-group h-8 w-full">
                                            @template.tag.icon(name = "search", className = "size-3.5 shrink-0 text-muted-foreground")
                                            <input type="search"
                                                   autocomplete="off"
                                                   data-api-scope-search
                                                   placeholder="${localizer.text("admin.clients.apiAccess.modal.filterScopes")}"
                                                   aria-label="${localizer.text("admin.clients.apiAccess.modal.filterScopes")}"
                                                   class="text-xs">
                                        </div>
                                    @endif
                                    <div class="max-h-44 overflow-y-auto rounded-lg border divide-y divide-border">
                                        @for(ResourceServerScope scope : view.definedScopes())
                                            <label class="flex items-start gap-2.5 px-3 py-2 text-sm hover:bg-muted/40"
                                                   data-api-scope-item
                                                   data-scope-search="${scope.name()} ${scope.description() != null ? scope.description() : ""}">
                                                <input type="checkbox"
                                                       class="input shrink-0 mt-0.5"
                                                       name="clientM2mScopes"
                                                       value="${scope.name()}"
                                                       checked="${view.clientM2mScopes().contains(scope.name())}">
                                                <span class="min-w-0">
                                                    <span class="block font-mono text-xs font-medium text-foreground break-all">${scope.name()}</span>
                                                    @if(scope.description() != null && !scope.description().isBlank())
                                                        <span class="block text-xs text-muted-foreground break-words">${scope.description()}</span>
                                                    @endif
                                                </span>
                                            </label>
                                        @endfor
                                    </div>
                                    <p class="hidden text-xs text-muted-foreground" data-api-scope-empty>${localizer.localize("admin.clients.apiAccess.modal.noMatchingScopes")}</p>
                                </div>
                            @endif
                        </div>

                        </form>
                    </section>
                    <footer>
                        <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                        <button type="submit" form="edit-api-access-form-${rsId}" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
                    </footer>
                    <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-dialog-close>
                        @template.tag.icon(name = "close")
                    </button>
                </div>
            </dialog>
        @endfor
    @endif
</div>
