@import java.time.Instant
@import java.util.List
@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.application.OAuth2ClientService
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.client.domain.OAuth2ClientCredential
@import com.yigitucun.warden.client.domain.OAuth2ClientCredentialType
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param AdminClientForm form
@param List<OAuth2ClientCredential> secretCredentials = List.of()
@param List<OAuth2ClientCredential> keyCertCredentials = List.of()
@param long activeKeyCertCount = 0
@param int maxKeyCertCredentials = 4
@param String authMethodErrorMessage = null
@param String secretErrorMessage = null
@param String credentialErrorMessage = null
@param boolean openAddCredentialModal = false
@param boolean openRotateSecretModal = false
@param String credentialFormType = "PUBLIC_KEY_JWK"

!{String baseUrl = "/admin/realms/" + realm.name() + "/clients/" + client.id().toString();}
!{String selectedMethod = form.authenticationMethods().isEmpty() ? OAuth2ClientService.AUTH_METHOD_NONE : form.authenticationMethods().getFirst();}
!{Instant nowInstant = Instant.now();}

<div class="space-y-6">
    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
        <div class="space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.credentials.authMethod.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.credentials.authMethod.description")}</p>
        </div>

        <form method="post" action="${baseUrl}/credentials/auth-method" class="space-y-5">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

            @if(authMethodErrorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${authMethodErrorMessage}</section>
                </div>
            @endif

            <fieldset class="fieldset">
                <legend class="sr-only">${localizer.localize("admin.clients.credentials.authMethod.title")}</legend>
                <div role="radiogroup" class="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                    <label for="cred-auth-basic" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="cred-auth-basic-label" class="break-words">${localizer.localize("admin.clients.authMethod.basic.title")}</strong>
                                <span id="cred-auth-basic-description" class="flex flex-col gap-0.5">
                                    <span class="font-mono text-[11px] break-all">client_secret_basic</span>
                                    <span class="break-words">${localizer.localize("admin.clients.authMethod.basic.desc")}</span>
                                </span>
                            </span>
                            <input type="radio" class="input" id="cred-auth-basic" name="authenticationMethod"
                                   value="${OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC}"
                                   checked="${OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC.equals(selectedMethod)}"
                                   aria-labelledby="cred-auth-basic-label" aria-describedby="cred-auth-basic-description" />
                        </span>
                    </label>
                    <label for="cred-auth-post" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="cred-auth-post-label" class="break-words">${localizer.localize("admin.clients.authMethod.post.title")}</strong>
                                <span id="cred-auth-post-description" class="flex flex-col gap-0.5">
                                    <span class="font-mono text-[11px] break-all">client_secret_post</span>
                                    <span class="break-words">${localizer.localize("admin.clients.authMethod.post.desc")}</span>
                                </span>
                            </span>
                            <input type="radio" class="input" id="cred-auth-post" name="authenticationMethod"
                                   value="${OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_POST}"
                                   checked="${OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_POST.equals(selectedMethod)}"
                                   aria-labelledby="cred-auth-post-label" aria-describedby="cred-auth-post-description" />
                        </span>
                    </label>
                    <label for="cred-auth-private-key-jwt" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="cred-auth-private-key-jwt-label" class="break-words">${localizer.localize("admin.clients.authMethod.privateKeyJwt.title")}</strong>
                                <span id="cred-auth-private-key-jwt-description" class="flex flex-col gap-0.5">
                                    <span class="font-mono text-[11px] break-all">private_key_jwt</span>
                                    <span class="break-words">${localizer.localize("admin.clients.authMethod.privateKeyJwt.desc")}</span>
                                </span>
                            </span>
                            <input type="radio" class="input" id="cred-auth-private-key-jwt" name="authenticationMethod"
                                   value="${OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT}"
                                   checked="${OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT.equals(selectedMethod)}"
                                   aria-labelledby="cred-auth-private-key-jwt-label" aria-describedby="cred-auth-private-key-jwt-description" />
                        </span>
                    </label>
                    <label for="cred-auth-tls" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="cred-auth-tls-label" class="break-words">${localizer.localize("admin.clients.authMethod.tlsClientAuth.title")}</strong>
                                <span id="cred-auth-tls-description" class="flex flex-col gap-0.5">
                                    <span class="font-mono text-[11px] break-all">tls_client_auth</span>
                                    <span class="break-words">${localizer.localize("admin.clients.authMethod.tlsClientAuth.desc")}</span>
                                </span>
                            </span>
                            <input type="radio" class="input" id="cred-auth-tls" name="authenticationMethod"
                                   value="${OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH}"
                                   checked="${OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH.equals(selectedMethod)}"
                                   aria-labelledby="cred-auth-tls-label" aria-describedby="cred-auth-tls-description" />
                        </span>
                    </label>
                    <label for="cred-auth-self-signed-mtls" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="cred-auth-self-signed-mtls-label" class="break-words">${localizer.localize("admin.clients.authMethod.selfSignedMtls.title")}</strong>
                                <span id="cred-auth-self-signed-mtls-description" class="flex flex-col gap-0.5">
                                    <span class="font-mono text-[11px] break-all">self_signed_tls_client_auth</span>
                                    <span class="break-words">${localizer.localize("admin.clients.authMethod.selfSignedMtls.desc")}</span>
                                </span>
                            </span>
                            <input type="radio" class="input" id="cred-auth-self-signed-mtls" name="authenticationMethod"
                                   value="${OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH}"
                                   checked="${OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH.equals(selectedMethod)}"
                                   aria-labelledby="cred-auth-self-signed-mtls-label" aria-describedby="cred-auth-self-signed-mtls-description" />
                        </span>
                    </label>
                    <label for="cred-auth-none" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="cred-auth-none-label" class="break-words">${localizer.localize("admin.clients.authMethod.none.title")}</strong>
                                <span id="cred-auth-none-description" class="flex flex-col gap-0.5">
                                    <span class="font-mono text-[11px] break-all">none</span>
                                    <span class="break-words">${localizer.localize("admin.clients.authMethod.none.desc")}</span>
                                </span>
                            </span>
                            <input type="radio" class="input" id="cred-auth-none" name="authenticationMethod"
                                   value="${OAuth2ClientService.AUTH_METHOD_NONE}"
                                   checked="${OAuth2ClientService.AUTH_METHOD_NONE.equals(selectedMethod)}"
                                   aria-labelledby="cred-auth-none-label" aria-describedby="cred-auth-none-description" />
                        </span>
                    </label>
                </div>
            </fieldset>

            <div class="border-t pt-4 space-y-4 ${OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT.equals(selectedMethod) ? "" : "hidden"}"
                 data-reveal-for-radio="authenticationMethod"
                 data-reveal-value="${OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT}">
                <div class="grid gap-4 lg:grid-cols-[1fr_minmax(0,220px)]">
                    <div class="space-y-2">
                        <label for="cred-jwk-set-url" class="label">${localizer.localize("admin.clients.field.jwkSetUrl")}</label>
                        <input id="cred-jwk-set-url"
                               name="jwkSetUrl"
                               type="url"
                               value="${form.jwkSetUrl()}"
                               placeholder="https://client.example.com/.well-known/jwks.json"
                               class="input w-full font-mono text-xs">
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.jwkSetUrlHelp")}</p>
                    </div>
                    <div class="space-y-2">
                        <label for="cred-signing-alg" class="label">${localizer.localize("admin.clients.field.signingAlg")}</label>
                        <select id="cred-signing-alg" name="tokenEndpointAuthSigningAlg" class="select w-full font-mono text-xs">
                            <option value="RS256" selected="${"RS256".equals(form.tokenEndpointAuthSigningAlg())}">RS256</option>
                            <option value="RS384" selected="${"RS384".equals(form.tokenEndpointAuthSigningAlg())}">RS384</option>
                            <option value="RS512" selected="${"RS512".equals(form.tokenEndpointAuthSigningAlg())}">RS512</option>
                            <option value="PS256" selected="${"PS256".equals(form.tokenEndpointAuthSigningAlg())}">PS256</option>
                            <option value="PS384" selected="${"PS384".equals(form.tokenEndpointAuthSigningAlg())}">PS384</option>
                            <option value="PS512" selected="${"PS512".equals(form.tokenEndpointAuthSigningAlg())}">PS512</option>
                            <option value="ES256" selected="${"ES256".equals(form.tokenEndpointAuthSigningAlg())}">ES256</option>
                            <option value="ES384" selected="${"ES384".equals(form.tokenEndpointAuthSigningAlg())}">ES384</option>
                            <option value="ES512" selected="${"ES512".equals(form.tokenEndpointAuthSigningAlg())}">ES512</option>
                        </select>
                    </div>
                </div>
            </div>

            <div class="border-t pt-4 space-y-4 ${OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH.equals(selectedMethod) ? "" : "hidden"}"
                 data-reveal-for-radio="authenticationMethod"
                 data-reveal-value="${OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH}">
                <div class="space-y-2 max-w-xl">
                    <label for="cred-subject-dn" class="label">${localizer.localize("admin.clients.field.subjectDn")}</label>
                    <input id="cred-subject-dn"
                           name="x509CertificateSubjectDn"
                           type="text"
                           value="${form.x509CertificateSubjectDn()}"
                           placeholder="CN=payments-service,O=Acme Corp,C=US"
                           class="input w-full font-mono text-xs">
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.subjectDnHelp")}</p>
                </div>
                <div class="flex items-start gap-2.5 rounded-lg border bg-muted/40 p-3 text-xs text-muted-foreground">
                    @template.tag.icon(name = "info", className = "size-4 shrink-0 mt-0.5")
                    <span>${localizer.localize("admin.clients.mtls.proxyNote")}</span>
                </div>
            </div>

            <div class="border-t pt-4 ${OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH.equals(selectedMethod) ? "" : "hidden"}"
                 data-reveal-for-radio="authenticationMethod"
                 data-reveal-value="${OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH}">
                <div class="flex items-start gap-2.5 rounded-lg border bg-muted/40 p-3 text-xs text-muted-foreground">
                    @template.tag.icon(name = "info", className = "size-4 shrink-0 mt-0.5")
                    <span>${localizer.localize("admin.clients.mtls.selfSignedNote")}</span>
                </div>
            </div>

            <div class="flex items-center justify-end pt-2">
                <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
            </div>
        </form>
    </section>

    @if(client.usesClientSecret() || !secretCredentials.isEmpty())
        <section id="client-secret-section" class="rounded-xl border bg-card overflow-hidden">
            <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b px-5 py-4 sm:px-6">
                <div class="space-y-1 min-w-0">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.credentials.secrets.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.credentials.secrets.description")}</p>
                </div>
                @if(client.usesClientSecret())
                    <button type="button" class="btn shrink-0 self-start sm:self-auto" data-variant="outline" data-dialog-open="rotate-secret-dialog">
                        @template.tag.icon(name = "refresh-cw", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.clients.detail.secret.rotateAction")}</span>
                    </button>
                @endif
            </div>

            @if(secretCredentials.isEmpty())
                <div class="p-6 text-sm text-muted-foreground">${localizer.localize("admin.clients.credentials.secrets.empty")}</div>
            @else
                <div class="table-container" tabindex="0">
                    <table class="table">
                        <thead>
                            <tr>
                                <th scope="col" class="text-left">${localizer.localize("admin.clients.credentials.table.label")}</th>
                                <th scope="col" class="text-left">${localizer.localize("admin.clients.credentials.table.prefix")}</th>
                                <th scope="col" class="text-left">${localizer.localize("admin.clients.credentials.table.status")}</th>
                                <th scope="col" class="text-right hidden md:table-cell">${localizer.localize("admin.clients.credentials.table.created")}</th>
                                <th scope="col" class="text-right">${localizer.localize("admin.clients.credentials.table.expires")}</th>
                                <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                            </tr>
                        </thead>
                        <tbody>
                            @for(OAuth2ClientCredential secret : secretCredentials)
                                !{boolean active = secret.isActive(nowInstant);}
                                <tr>
                                    <td class="text-left text-sm font-medium text-foreground align-middle">${secret.label()}</td>
                                    <td class="text-left font-mono text-xs text-muted-foreground align-middle whitespace-nowrap">
                                        ${secret.secretPrefix() != null ? secret.secretPrefix() + "••••••" : "••••••"}
                                    </td>
                                    <td class="text-left align-middle whitespace-nowrap">
                                        @if(secret.isRevoked())
                                            @template.tag.statusBadge(variant = "danger", label = @`${localizer.localize("admin.clients.credentials.status.revoked")}`)
                                        @elseif(secret.isExpired(nowInstant))
                                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.clients.credentials.status.expired")}`)
                                        @else
                                            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("admin.clients.credentials.status.active")}`)
                                        @endif
                                    </td>
                                    <td class="text-right text-xs text-muted-foreground tabular-nums whitespace-nowrap align-middle hidden md:table-cell">
                                        ${AdminLayoutModel.formatTimestamp(secret.createdAt())}
                                    </td>
                                    <td class="text-right text-xs text-muted-foreground tabular-nums whitespace-nowrap align-middle">
                                        ${secret.expiresAt() != null ? AdminLayoutModel.formatTimestamp(secret.expiresAt()) : localizer.text("admin.clients.credentials.ttl.never")}
                                    </td>
                                    <td class="text-right whitespace-nowrap align-middle">
                                        @if(active)
                                            <form method="post" action="${baseUrl}/credentials/${secret.id().toString()}/revoke" class="inline-block">
                                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                <button type="button"
                                                        class="btn text-muted-foreground hover:text-destructive"
                                                        data-variant="ghost"
                                                        data-size="xs"
                                                        data-confirm-submit="true"
                                                        data-confirm-title="${localizer.text("admin.clients.credentials.revoke.title")}"
                                                        data-confirm-message="${localizer.text("admin.clients.credentials.revoke.message", secret.label())}"
                                                        data-confirm-action="${localizer.text("admin.clients.credentials.action.revoke")}">
                                                    ${localizer.localize("admin.clients.credentials.action.revoke")}
                                                </button>
                                            </form>
                                        @else
                                            <span class="text-xs text-muted-foreground">—</span>
                                        @endif
                                    </td>
                                </tr>
                            @endfor
                        </tbody>
                    </table>
                </div>
            @endif
        </section>
    @endif

    @if(client.usesPrivateKeyJwt() || client.usesSelfSignedTlsClientAuth() || !keyCertCredentials.isEmpty())
        <section id="client-keys-section" class="rounded-xl border bg-card overflow-hidden">
            <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b px-5 py-4 sm:px-6">
                <div class="space-y-1 min-w-0">
                    <div class="flex flex-wrap items-center gap-2">
                        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.credentials.keys.title")}</h2>
                        <span class="badge tabular-nums" data-variant="${activeKeyCertCount >= maxKeyCertCredentials ? "destructive" : "secondary"}">
                            ${activeKeyCertCount} / ${maxKeyCertCredentials}
                        </span>
                    </div>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.credentials.keys.description", maxKeyCertCredentials)}</p>
                </div>
                <button type="button"
                        class="btn shrink-0 self-start sm:self-auto"
                        data-variant="primary"
                        data-dialog-open="add-credential-dialog"
                        disabled="${activeKeyCertCount >= maxKeyCertCredentials}">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.clients.credentials.action.add")}</span>
                </button>
            </div>

            @if(keyCertCredentials.isEmpty())
                <div class="p-6">
                    @template.components.empty_state(
                        iconName = "key-round",
                        title = localizer.text("admin.clients.credentials.keys.emptyTitle"),
                        description = localizer.text("admin.clients.credentials.keys.emptyDescription"),
                        bordered = false
                    )
                </div>
            @else
                <div class="table-container" tabindex="0">
                    <table class="table">
                        <thead>
                            <tr>
                                <th scope="col" class="text-left">${localizer.localize("admin.clients.credentials.table.label")}</th>
                                <th scope="col" class="text-left">${localizer.localize("admin.clients.credentials.table.type")}</th>
                                <th scope="col" class="text-left">${localizer.localize("admin.clients.credentials.table.identifier")}</th>
                                <th scope="col" class="text-left">${localizer.localize("admin.clients.credentials.table.status")}</th>
                                <th scope="col" class="text-right">${localizer.localize("admin.clients.credentials.table.expires")}</th>
                                <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                            </tr>
                        </thead>
                        <tbody>
                            @for(OAuth2ClientCredential cred : keyCertCredentials)
                                !{boolean active = cred.isActive(nowInstant);}
                                !{String identifier = cred.credentialType() == OAuth2ClientCredentialType.PUBLIC_KEY_JWK ? cred.jwkKid() : cred.certThumbprintSha256();}
                                <tr>
                                    <td class="text-left text-sm font-medium text-foreground align-middle">${cred.label()}</td>
                                    <td class="text-left align-middle whitespace-nowrap">
                                        <span class="badge font-mono" data-variant="secondary">
                                            ${cred.credentialType() == OAuth2ClientCredentialType.PUBLIC_KEY_JWK ? "JWK" : "X.509"}
                                        </span>
                                    </td>
                                    <td class="text-left align-middle">
                                        @if(identifier != null)
                                            <div class="flex items-center gap-1.5 min-w-0">
                                                <span class="font-mono text-xs text-muted-foreground max-w-[14rem] truncate" title="${identifier}">${identifier}</span>
                                                <button type="button"
                                                        class="btn shrink-0"
                                                        data-variant="ghost"
                                                        data-size="icon-xs"
                                                        data-copy-value="${identifier}"
                                                        data-copied-label="${localizer.text("common.copied")}"
                                                        aria-label="${localizer.text("common.copy")}"
                                                        title="${localizer.text("common.copy")}">
                                                    @template.tag.icon(name = "copy")
                                                </button>
                                            </div>
                                        @else
                                            <span class="text-xs text-muted-foreground">—</span>
                                        @endif
                                    </td>
                                    <td class="text-left align-middle whitespace-nowrap">
                                        @if(cred.isRevoked())
                                            @template.tag.statusBadge(variant = "danger", label = @`${localizer.localize("admin.clients.credentials.status.revoked")}`)
                                        @elseif(cred.isExpired(nowInstant))
                                            @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("admin.clients.credentials.status.expired")}`)
                                        @else
                                            @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("admin.clients.credentials.status.active")}`)
                                        @endif
                                    </td>
                                    <td class="text-right text-xs text-muted-foreground tabular-nums whitespace-nowrap align-middle">
                                        ${cred.expiresAt() != null ? AdminLayoutModel.formatTimestamp(cred.expiresAt()) : localizer.text("admin.clients.credentials.ttl.never")}
                                    </td>
                                    <td class="text-right whitespace-nowrap align-middle">
                                        @if(active)
                                            <form method="post" action="${baseUrl}/credentials/${cred.id().toString()}/revoke" class="inline-block">
                                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                <button type="button"
                                                        class="btn text-muted-foreground hover:text-destructive"
                                                        data-variant="ghost"
                                                        data-size="xs"
                                                        data-confirm-submit="true"
                                                        data-confirm-title="${localizer.text("admin.clients.credentials.revoke.title")}"
                                                        data-confirm-message="${localizer.text("admin.clients.credentials.revoke.message", cred.label())}"
                                                        data-confirm-action="${localizer.text("admin.clients.credentials.action.revoke")}">
                                                    ${localizer.localize("admin.clients.credentials.action.revoke")}
                                                </button>
                                            </form>
                                        @else
                                            <span class="text-xs text-muted-foreground">—</span>
                                        @endif
                                    </td>
                                </tr>
                            @endfor
                        </tbody>
                    </table>
                </div>
            @endif
        </section>
    @endif

    <dialog id="rotate-secret-dialog"
            class="dialog"
            aria-labelledby="rotate-secret-dialog-title"
            aria-describedby="rotate-secret-dialog-desc"
            data-auto-open-dialog="${openRotateSecretModal ? "true" : null}"
            data-reset-on-close="true">
        <div class="sm:max-w-md">
            <header>
                <h2 id="rotate-secret-dialog-title">${localizer.localize("admin.clients.credentials.rotateModal.title")}</h2>
                <p id="rotate-secret-dialog-desc">${localizer.localize("admin.clients.credentials.rotateModal.description")}</p>
            </header>
            <section>
                <form id="rotate-secret-form" method="post" action="${baseUrl}/credentials/secrets" class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                    @if(secretErrorMessage != null)
                        <div role="alert" class="alert" data-variant="destructive" data-dialog-error="true">
                            @template.tag.icon(name = "alert-circle")
                            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                            <section>${secretErrorMessage}</section>
                        </div>
                    @endif

                    <div class="field gap-2">
                        <label for="secret-label" class="label">${localizer.localize("admin.clients.credentials.field.label")}</label>
                        <input id="secret-label" name="label" type="text" maxlength="100"
                               placeholder="${localizer.text("admin.clients.credentials.field.secretLabelPlaceholder")}"
                               class="input w-full">
                    </div>

                    <div class="field gap-2">
                        <label for="secret-ttl" class="label">${localizer.localize("admin.clients.credentials.field.ttl")}</label>
                        <select id="secret-ttl" name="ttlPreset" class="select w-full" data-default-value="90d">
                            <option value="never">${localizer.localize("admin.clients.credentials.ttl.never")}</option>
                            <option value="24h">${localizer.localize("admin.clients.credentials.ttl.24h")}</option>
                            <option value="7d">${localizer.localize("admin.clients.credentials.ttl.7d")}</option>
                            <option value="30d">${localizer.localize("admin.clients.credentials.ttl.30d")}</option>
                            <option value="90d" selected>${localizer.localize("admin.clients.credentials.ttl.90d")}</option>
                        </select>
                    </div>

                    <label class="flex items-start gap-2.5 text-sm text-foreground">
                        <input type="checkbox" class="input shrink-0 mt-0.5" name="keepExisting" value="true" checked>
                        <span>
                            <span class="block font-medium">${localizer.localize("admin.clients.credentials.field.keepExisting")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.credentials.field.keepExistingHelp")}</span>
                        </span>
                    </label>
                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                <button type="submit" form="rotate-secret-form" class="btn" data-variant="primary">${localizer.localize("admin.clients.credentials.action.generateSecret")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-dialog-close>
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>

    <dialog id="add-credential-dialog"
            class="dialog"
            aria-labelledby="add-credential-dialog-title"
            aria-describedby="add-credential-dialog-desc"
            data-auto-open-dialog="${openAddCredentialModal ? "true" : null}"
            data-reset-on-close="true">
        <div class="sm:max-w-lg">
            <header>
                <h2 id="add-credential-dialog-title">${localizer.localize("admin.clients.credentials.addModal.title")}</h2>
                <p id="add-credential-dialog-desc">${localizer.localize("admin.clients.credentials.addModal.description")}</p>
            </header>
            <section class="overflow-y-auto">
                <form id="add-credential-form" method="post" action="${baseUrl}/credentials/keys" class="space-y-4">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                @if(credentialErrorMessage != null)
                    <div role="alert" class="alert" data-variant="destructive" data-dialog-error="true">
                        @template.tag.icon(name = "alert-circle")
                        <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                        <section>${credentialErrorMessage}</section>
                    </div>
                @endif

                <fieldset class="fieldset">
                    <legend data-variant="label">${localizer.localize("admin.clients.credentials.table.type")}</legend>
                    <div role="radiogroup" class="grid gap-2.5 sm:grid-cols-2">
                        <label for="cred-type-jwk" class="flex">
                            <span class="field" data-orientation="horizontal">
                                <span class="min-w-0">
                                    <strong id="cred-type-jwk-label">${localizer.localize("admin.clients.credentials.type.publicKeyJwk")}</strong>
                                    <span id="cred-type-jwk-description">RSA / EC (private_key_jwt)</span>
                                </span>
                                <input type="radio" class="input" id="cred-type-jwk" name="credentialType" value="PUBLIC_KEY_JWK"
                                       checked="${!"X509_CERT".equals(credentialFormType)}"
                                       aria-labelledby="cred-type-jwk-label" aria-describedby="cred-type-jwk-description" />
                            </span>
                        </label>
                        <label for="cred-type-x509" class="flex">
                            <span class="field" data-orientation="horizontal">
                                <span class="min-w-0">
                                    <strong id="cred-type-x509-label">X.509 Certificate</strong>
                                    <span id="cred-type-x509-description">PEM (self_signed_tls_client_auth)</span>
                                </span>
                                <input type="radio" class="input" id="cred-type-x509" name="credentialType" value="X509_CERT"
                                       checked="${"X509_CERT".equals(credentialFormType)}"
                                       aria-labelledby="cred-type-x509-label" aria-describedby="cred-type-x509-description" />
                            </span>
                        </label>
                    </div>
                </fieldset>

                <div class="field gap-2">
                    <label for="cred-key-label" class="label">${localizer.localize("admin.clients.credentials.field.label")}</label>
                    <input id="cred-key-label" name="label" type="text" maxlength="100" required
                           placeholder="${localizer.text("admin.clients.credentials.field.keyLabelPlaceholder")}"
                           class="input w-full">
                </div>

                <div class="space-y-4 ${"X509_CERT".equals(credentialFormType) ? "hidden" : ""}"
                     data-reveal-for-radio="credentialType"
                     data-reveal-value="PUBLIC_KEY_JWK">
                    <div class="field gap-2">
                        <label for="cred-public-jwk" class="label">${localizer.localize("admin.clients.credentials.field.publicJwk")}</label>
                        <textarea id="cred-public-jwk"
                                  name="publicJwkJson"
                                  rows="5"
                                  placeholder='{"kty":"RSA","kid":"key-1","n":"...","e":"AQAB"}'
                                  class="textarea w-full font-mono text-xs"></textarea>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.credentials.field.publicJwkHelp")}</p>
                    </div>
                    <div class="field gap-2">
                        <label for="cred-jwk-ttl" class="label">${localizer.localize("admin.clients.credentials.field.ttl")}</label>
                        <select id="cred-jwk-ttl" name="ttlPreset" class="select w-full" data-default-value="never">
                            <option value="never" selected>${localizer.localize("admin.clients.credentials.ttl.never")}</option>
                            <option value="24h">${localizer.localize("admin.clients.credentials.ttl.24h")}</option>
                            <option value="7d">${localizer.localize("admin.clients.credentials.ttl.7d")}</option>
                            <option value="30d">${localizer.localize("admin.clients.credentials.ttl.30d")}</option>
                            <option value="90d">${localizer.localize("admin.clients.credentials.ttl.90d")}</option>
                        </select>
                    </div>
                </div>

                <div class="space-y-2 ${"X509_CERT".equals(credentialFormType) ? "" : "hidden"}"
                     data-reveal-for-radio="credentialType"
                     data-reveal-value="X509_CERT">
                    <div class="field gap-2">
                        <label for="cred-cert-pem" class="label">${localizer.localize("admin.clients.credentials.field.certPem")}</label>
                        <textarea id="cred-cert-pem"
                                  name="certPem"
                                  rows="6"
                                  placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
                                  class="textarea w-full font-mono text-xs"></textarea>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.credentials.field.certPemHelp")}</p>
                    </div>
                </div>

                </form>
            </section>
            <footer>
                <button type="button" class="btn" data-variant="outline" data-dialog-close>${localizer.localize("common.cancel")}</button>
                <button type="submit" form="add-credential-form" class="btn" data-variant="primary">${localizer.localize("admin.clients.credentials.action.add")}</button>
            </footer>
            <button type="button" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.close")}" data-dialog-close>
                @template.tag.icon(name = "close")
            </button>
        </div>
    </dialog>
</div>
