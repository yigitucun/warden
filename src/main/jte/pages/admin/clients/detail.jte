@import java.util.List
@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.application.ClientConnectionsView
@import com.yigitucun.warden.client.application.ClientQuickstartSnippets
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.client.domain.OAuth2ClientCredential
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.resourceserver.application.ClientApiAccessView
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param AdminClientForm form
@param String activeTab = "settings"
@param List<OAuth2ClientCredential> secretCredentials = List.of()
@param List<OAuth2ClientCredential> keyCertCredentials = List.of()
@param long activeKeyCertCount = 0
@param int maxKeyCertCredentials = 4
@param String generatedClientSecret = null
@param String editErrorMessage = null
@param String editStatusMessage = null
@param String urlsErrorMessage = null
@param String urlsStatusMessage = null
@param String authMethodErrorMessage = null
@param String authMethodStatusMessage = null
@param String secretErrorMessage = null
@param String secretStatusMessage = null
@param String credentialErrorMessage = null
@param String credentialStatusMessage = null
@param String statusUpdateMessage = null
@param String deleteErrorMessage = null
@param boolean openAddCredentialModal = false
@param boolean openRotateSecretModal = false
@param String credentialFormType = "PUBLIC_KEY_JWK"
@param List<ClientApiAccessView> apiAccessViews = List.of()
@param String apiAccessErrorMessage = null
@param String openApiAccessModalId = null
@param ClientConnectionsView connectionsView = null
@param String connectionsErrorMessage = null
@param String connectionsStatusMessage = null
@param ClientQuickstartSnippets quickstartSnippets = null

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/clients/" + client.id().toString();
    String monogramSource = (client.clientName() != null && !client.clientName().isBlank())
            ? client.clientName().trim()
            : client.clientId();
    String monogram = monogramSource.isEmpty() ? "?" : monogramSource.substring(0, 1).toUpperCase(java.util.Locale.ROOT);
}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = client.clientName(),
    content = @`
        <div class="max-w-5xl mx-auto space-y-6">
            <div class="space-y-3">
                <a href="/admin/realms/${realm.name()}/clients" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.clients.action.backToList")}</span>
                </a>
                <div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between min-w-0">
                    <div class="flex items-start gap-3.5 min-w-0">
                        <div class="size-11 shrink-0 rounded-lg border border-border bg-muted/60 flex items-center justify-center text-base font-semibold text-foreground select-none"
                             aria-hidden="true">${monogram}</div>
                        <div class="space-y-1.5 min-w-0">
                            <div class="flex flex-wrap items-center gap-2 min-w-0">
                                <h1 class="text-2xl font-semibold tracking-tight break-words">${client.clientName()}</h1>
                                @if(client.isPublic())
                                    <span class="badge" data-variant="secondary">${localizer.localize("admin.clients.type.public")}</span>
                                @else
                                    <span class="badge" data-variant="outline">${localizer.localize("admin.clients.type.confidential")}</span>
                                @endif
                                <span class="badge font-mono" data-variant="secondary">${client.applicationType().name()}</span>
                                @if(client.firstParty())
                                    <span class="badge" data-variant="outline">${localizer.localize("admin.clients.ownership.firstPartyBadge")}</span>
                                @else
                                    <span class="badge" data-variant="secondary">${localizer.localize("admin.clients.ownership.thirdPartyBadge")}</span>
                                @endif
                                <span id="client-header-status-badge" class="inline-flex">
                                    @if(client.enabled())
                                        @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                                    @else
                                        @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                    @endif
                                </span>
                            </div>
                            <div class="flex flex-wrap items-center gap-2 text-xs text-muted-foreground min-w-0">
                                <span>${localizer.localize("admin.clients.field.clientId")}</span>
                                <span class="inline-flex items-center gap-1 rounded-md border border-border bg-muted/40 px-2 py-0.5 max-w-full min-w-0">
                                    <code class="font-mono text-xs text-foreground truncate">${client.clientId()}</code>
                                    <button type="button"
                                            class="btn shrink-0"
                                            data-variant="ghost"
                                            data-size="icon-xs"
                                            data-copy-value="${client.clientId()}"
                                            data-copied-label="${localizer.text("common.copied")}"
                                            aria-label="${localizer.text("common.copy")} ${localizer.text("admin.clients.field.clientId")}"
                                            title="${localizer.text("common.copy")}">
                                        @template.tag.icon(name = "copy")
                                    </button>
                                </span>
                            </div>
                        </div>
                    </div>

                    @if(quickstartSnippets != null)
                        <button type="button"
                                class="btn shrink-0 self-start"
                                data-variant="outline"
                                data-dialog-open="client-quickstart-dialog">
                            @template.tag.icon(name = "code", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.clients.quickstart.action")}</span>
                        </button>
                    @endif
                </div>

                <div class="border-b border-border overflow-x-auto pt-1">
                    <nav aria-label="${localizer.text("admin.clients.tabs.aria")}" class="tabs h-auto pb-1.5 min-w-max gap-4" data-variant="line">
                        <a href="${baseUrl}?tab=settings"
                           aria-current="${"settings".equals(activeTab) ? "page" : null}"
                           class="px-1 py-2">
                            <span>${localizer.localize("admin.clients.tab.settings")}</span>
                        </a>
                        <a href="${baseUrl}?tab=urls"
                           aria-current="${"urls".equals(activeTab) ? "page" : null}"
                           class="px-1 py-2">
                            <span>${localizer.localize("admin.clients.tab.urls")}</span>
                        </a>
                        <a href="${baseUrl}?tab=credentials"
                           aria-current="${"credentials".equals(activeTab) ? "page" : null}"
                           class="px-1 py-2">
                            <span>${localizer.localize("admin.clients.tab.credentials")}</span>
                        </a>
                        <a href="${baseUrl}?tab=api-access"
                           aria-current="${"api-access".equals(activeTab) ? "page" : null}"
                           class="px-1 py-2">
                            <span>${localizer.localize("admin.clients.tab.apiAccess")}</span>
                        </a>
                        <a href="${baseUrl}?tab=connections"
                           aria-current="${"connections".equals(activeTab) ? "page" : null}"
                           class="px-1 py-2">
                            <span>${localizer.localize("admin.clients.tab.connections")}</span>
                        </a>
                    </nav>
                </div>
            </div>

            @if(generatedClientSecret != null)
                <div id="one-time-client-secret" role="alert" class="rounded-xl border bg-muted/60 p-4 space-y-3">
                    <div class="flex items-start gap-2.5">
                        @template.tag.icon(name = "alert-triangle", className = "size-4 shrink-0 mt-0.5 text-foreground")
                        <div class="space-y-1 min-w-0">
                            <p class="text-sm font-medium text-foreground">${localizer.localize("admin.clients.detail.secret.oneTimeTitle")}</p>
                            <p class="text-xs text-foreground/80">${localizer.localize("admin.clients.detail.secret.oneTimeWarning")}</p>
                        </div>
                    </div>
                    <div class="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2 min-w-0">
                        <code class="font-mono text-xs text-foreground break-all select-all">${generatedClientSecret}</code>
                        <button type="button"
                                class="btn shrink-0"
                                data-variant="outline"
                                data-copy-value="${generatedClientSecret}"
                                data-copied-label="${localizer.text("common.copied")}"
                                aria-label="${localizer.text("common.copy")} ${localizer.text("admin.clients.detail.secret.title")}"
                                title="${localizer.text("common.copy")}">
                            @template.tag.icon(name = "copy", dataIcon = "inline-start")
                            <span>${localizer.localize("common.copy")}</span>
                        </button>
                    </div>
                </div>
            @endif

            @if("urls".equals(activeTab))
                @template.pages.admin.clients.urlsTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    client = client,
                    form = form,
                    urlsErrorMessage = urlsErrorMessage
                )
            @elseif("credentials".equals(activeTab))
                @template.pages.admin.clients.credentialsTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    client = client,
                    form = form,
                    secretCredentials = secretCredentials,
                    keyCertCredentials = keyCertCredentials,
                    activeKeyCertCount = activeKeyCertCount,
                    maxKeyCertCredentials = maxKeyCertCredentials,
                    authMethodErrorMessage = authMethodErrorMessage,
                    secretErrorMessage = secretErrorMessage,
                    credentialErrorMessage = credentialErrorMessage,
                    openAddCredentialModal = openAddCredentialModal,
                    openRotateSecretModal = openRotateSecretModal,
                    credentialFormType = credentialFormType
                )
            @elseif("api-access".equals(activeTab))
                @template.pages.admin.clients.apiAccessTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    client = client,
                    apiAccessViews = apiAccessViews,
                    apiAccessErrorMessage = apiAccessErrorMessage,
                    openApiAccessModalId = openApiAccessModalId
                )
            @elseif("connections".equals(activeTab))
                @template.pages.admin.clients.connectionsTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    client = client,
                    connectionsView = connectionsView,
                    connectionsErrorMessage = connectionsErrorMessage,
                    connectionsStatusMessage = connectionsStatusMessage
                )
            @else
                @template.pages.admin.clients.settingsTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    client = client,
                    form = form,
                    editErrorMessage = editErrorMessage,
                    statusUpdateMessage = statusUpdateMessage,
                    deleteErrorMessage = deleteErrorMessage
                )
            @endif

            @if(quickstartSnippets != null)
                !{String qsDefault = quickstartSnippets.defaultTab();}
                <dialog id="client-quickstart-dialog"
                        class="dialog"
                        aria-labelledby="client-quickstart-dialog-title"
                        aria-describedby="client-quickstart-dialog-desc">
                    <div class="sm:max-w-2xl min-w-0">
                        <header>
                            <h2 id="client-quickstart-dialog-title">${localizer.localize("admin.clients.quickstart.title", client.clientName())}</h2>
                            <p id="client-quickstart-dialog-desc">${localizer.localize("admin.clients.quickstart.description")}</p>
                        </header>
                        <button type="button"
                                data-dialog-close
                                aria-label="${localizer.text("common.close")}"
                                class="rounded-sm p-1 text-muted-foreground hover:text-foreground">
                            @template.tag.icon(name = "close")
                        </button>

                        <div class="space-y-4 min-w-0">
                            <div class="flex items-center justify-between gap-2 rounded-lg bg-muted/40 px-3 py-2 min-w-0">
                                <div class="flex items-center gap-2 min-w-0">
                                    <span class="text-xs font-medium text-muted-foreground shrink-0">${localizer.localize("admin.clients.quickstart.issuer")}</span>
                                    <code class="font-mono text-xs text-foreground truncate">${quickstartSnippets.issuerUri()}</code>
                                </div>
                                <button type="button"
                                        class="btn shrink-0"
                                        data-variant="ghost"
                                        data-size="icon-xs"
                                        data-copy-value="${quickstartSnippets.issuerUri()}"
                                        data-copied-label="${localizer.text("common.copied")}"
                                        aria-label="${localizer.text("common.copy")} ${localizer.text("admin.clients.quickstart.issuer")}"
                                        title="${localizer.text("common.copy")}">
                                    @template.tag.icon(name = "copy")
                                </button>
                            </div>

                            <div class="space-y-3 min-w-0" data-quickstart-tabs>
                                <div class="overflow-x-auto">
                                    <nav class="tabs h-auto pb-1.5 min-w-max gap-1" data-variant="line" aria-label="${localizer.text("admin.clients.quickstart.tabs.aria")}">
                                        <button type="button"
                                                role="tab"
                                                id="qs-tab-spring-boot"
                                                aria-controls="qs-panel-spring-boot"
                                                aria-selected="${ClientQuickstartSnippets.TAB_SPRING_BOOT.equals(qsDefault) ? "true" : "false"}"
                                                data-quickstart-tab="${ClientQuickstartSnippets.TAB_SPRING_BOOT}"
                                                data-active="${ClientQuickstartSnippets.TAB_SPRING_BOOT.equals(qsDefault) ? "true" : "false"}"
                                                class="px-2.5 py-1.5 text-sm">
                                            ${localizer.localize("admin.clients.quickstart.tab.springBoot")}
                                        </button>
                                        <button type="button"
                                                role="tab"
                                                id="qs-tab-spa"
                                                aria-controls="qs-panel-spa"
                                                aria-selected="${ClientQuickstartSnippets.TAB_SPA.equals(qsDefault) ? "true" : "false"}"
                                                data-quickstart-tab="${ClientQuickstartSnippets.TAB_SPA}"
                                                data-active="${ClientQuickstartSnippets.TAB_SPA.equals(qsDefault) ? "true" : "false"}"
                                                class="px-2.5 py-1.5 text-sm">
                                            ${localizer.localize("admin.clients.quickstart.tab.spa")}
                                        </button>
                                        <button type="button"
                                                role="tab"
                                                id="qs-tab-curl"
                                                aria-controls="qs-panel-curl"
                                                aria-selected="${ClientQuickstartSnippets.TAB_CURL.equals(qsDefault) ? "true" : "false"}"
                                                data-quickstart-tab="${ClientQuickstartSnippets.TAB_CURL}"
                                                data-active="${ClientQuickstartSnippets.TAB_CURL.equals(qsDefault) ? "true" : "false"}"
                                                class="px-2.5 py-1.5 text-sm">
                                            ${localizer.localize("admin.clients.quickstart.tab.curl")}
                                        </button>
                                        <button type="button"
                                                role="tab"
                                                id="qs-tab-native"
                                                aria-controls="qs-panel-native"
                                                aria-selected="${ClientQuickstartSnippets.TAB_NATIVE.equals(qsDefault) ? "true" : "false"}"
                                                data-quickstart-tab="${ClientQuickstartSnippets.TAB_NATIVE}"
                                                data-active="${ClientQuickstartSnippets.TAB_NATIVE.equals(qsDefault) ? "true" : "false"}"
                                                class="px-2.5 py-1.5 text-sm">
                                            ${localizer.localize("admin.clients.quickstart.tab.native")}
                                        </button>
                                    </nav>
                                </div>

                                <div class="proxy-code-container relative rounded-lg border overflow-hidden min-w-0 max-w-full">
                                    <button type="button"
                                            class="proxy-code-copy-btn btn"
                                            data-variant="ghost"
                                            data-size="xs"
                                            data-quickstart-copy
                                            data-copy-value="${quickstartSnippets.snippetForTab(qsDefault)}"
                                            data-copied-label="${localizer.text("common.copied")}"
                                            title="${localizer.text("common.copy")}">
                                        @template.tag.icon(name = "copy", className = "size-3.5 shrink-0", dataIcon = "inline-start")
                                        <span>${localizer.localize("common.copy")}</span>
                                    </button>

                                    <pre id="qs-panel-spring-boot"
                                         role="tabpanel"
                                         aria-labelledby="qs-tab-spring-boot"
                                         data-quickstart-panel="${ClientQuickstartSnippets.TAB_SPRING_BOOT}"
                                         class="proxy-code-pre max-w-full overflow-x-auto max-h-96 ${ClientQuickstartSnippets.TAB_SPRING_BOOT.equals(qsDefault) ? "" : "hidden"}"><code>${quickstartSnippets.springBootYaml()}</code></pre>

                                    <pre id="qs-panel-spa"
                                         role="tabpanel"
                                         aria-labelledby="qs-tab-spa"
                                         data-quickstart-panel="${ClientQuickstartSnippets.TAB_SPA}"
                                         class="proxy-code-pre max-w-full overflow-x-auto max-h-96 ${ClientQuickstartSnippets.TAB_SPA.equals(qsDefault) ? "" : "hidden"}"><code>${quickstartSnippets.spaFetchJs()}</code></pre>

                                    <pre id="qs-panel-curl"
                                         role="tabpanel"
                                         aria-labelledby="qs-tab-curl"
                                         data-quickstart-panel="${ClientQuickstartSnippets.TAB_CURL}"
                                         class="proxy-code-pre max-w-full overflow-x-auto max-h-96 ${ClientQuickstartSnippets.TAB_CURL.equals(qsDefault) ? "" : "hidden"}"><code>${quickstartSnippets.curlCommand()}</code></pre>

                                    <pre id="qs-panel-native"
                                         role="tabpanel"
                                         aria-labelledby="qs-tab-native"
                                         data-quickstart-panel="${ClientQuickstartSnippets.TAB_NATIVE}"
                                         class="proxy-code-pre max-w-full overflow-x-auto max-h-96 ${ClientQuickstartSnippets.TAB_NATIVE.equals(qsDefault) ? "" : "hidden"}"><code>${quickstartSnippets.nativeCliSnippet()}</code></pre>
                                </div>

                                <p class="text-xs text-muted-foreground">${localizer.text("admin.clients.quickstart.secretNote")}</p>
                            </div>
                        </div>

                        <footer class="flex items-center justify-end pt-2">
                            <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.close")}</button>
                        </footer>
                    </div>
                </dialog>
            @endif
        </div>
    `
)
