@import java.util.List
@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.application.ClientConnectionsView
@import com.yigitucun.warden.client.domain.ClaimTemplateRule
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
@param List<ClaimTemplateRule> claimTemplates = List.of()
@param String claimTemplateErrorMessage = null
@param String claimTemplateStatusMessage = null
@param String claimTemplateFormName = ""
@param String claimTemplateFormSource = "USER_PUBLIC_METADATA"
@param String claimTemplateFormPath = ""
@param String claimTemplateFormStaticValue = ""
@param String claimTemplateFormStaticType = "string"
@param String claimTemplateFormTarget = "ACCESS_TOKEN"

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
                <div class="flex items-center justify-between gap-4 min-w-0">
                    <div class="flex min-w-0 items-center gap-3.5">
                        <div class="size-12 shrink-0 rounded-lg border border-border bg-muted/60 text-lg font-semibold text-foreground flex items-center justify-center uppercase select-none"
                             aria-hidden="true">${monogram}</div>
                        <div class="min-w-0 flex flex-col gap-1">
                            <h1 class="text-2xl font-semibold tracking-tight leading-tight truncate">${client.clientName()}</h1>
                            <div class="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-muted-foreground min-w-0">
                                <span>${localizer.localize("admin.clients.applicationType." + client.applicationType().name())}</span>
                                <span aria-hidden="true">&bull;</span>
                                <span>${localizer.localize("admin.clients.field.clientId")}</span>
                                <span class="inline-flex items-center gap-1 max-w-full min-w-0">
                                    <code class="rounded-md bg-muted px-2 py-0.5 font-mono text-xs text-foreground/90 truncate">${client.clientId()}</code>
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
                    <span id="client-header-status-badge" class="inline-flex shrink-0">
                        @if(client.enabled())
                            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                        @else
                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                        @endif
                    </span>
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
                        <a href="${baseUrl}?tab=claim-templates"
                           aria-current="${"claim-templates".equals(activeTab) ? "page" : null}"
                           class="px-1 py-2">
                            <span>${localizer.localize("admin.clients.tab.claimTemplates")}</span>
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
            @elseif("claim-templates".equals(activeTab))
                @template.pages.admin.clients.claimTemplatesTab(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    client = client,
                    claimTemplates = claimTemplates,
                    claimTemplateErrorMessage = claimTemplateErrorMessage,
                    claimTemplateStatusMessage = claimTemplateStatusMessage,
                    claimTemplateFormName = claimTemplateFormName,
                    claimTemplateFormSource = claimTemplateFormSource,
                    claimTemplateFormPath = claimTemplateFormPath,
                    claimTemplateFormStaticValue = claimTemplateFormStaticValue,
                    claimTemplateFormStaticType = claimTemplateFormStaticType,
                    claimTemplateFormTarget = claimTemplateFormTarget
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
        </div>
    `
)
