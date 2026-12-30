@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.application.OAuth2ClientService
@import com.yigitucun.warden.client.domain.OAuth2ApplicationType
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param AdminClientForm form
@param String errorMessage = null

!{
    String selectedMethod = form.primaryAuthMethod();
    String realmDefaultLabel = realm.requireNonVerifiableCallbackConfirmation()
            ? localizer.text("common.enabled")
            : localizer.text("common.disabled");
    boolean openAdvanced = errorMessage != null && form.hasAdvancedValues();
}

<form id="create-client-form"
      method="post"
      action="/admin/realms/${realm.name()}/clients"
      hx-post="/admin/realms/${realm.name()}/clients"
      hx-target="#create-client-form"
      hx-swap="outerHTML"
      hx-disinherit="hx-target hx-swap"
      class="space-y-6">
    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

    @if(errorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${errorMessage}</section>
        </div>
    @endif

    <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="client-id" class="label">${localizer.localize("admin.clients.field.clientId")}</label>
            <input id="client-id"
                   name="clientId"
                   type="text"
                   value="${form.clientId()}"
                   class="input w-full font-mono text-xs"
                   placeholder="${localizer.text("admin.clients.field.clientIdPlaceholder")}"
                   aria-describedby="client-id-help"
                   required
                   maxlength="128"
                   autocomplete="off"
                   autofocus>
            <p id="client-id-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.clientIdHelp")}</p>
        </div>

        <div class="space-y-2">
            <label for="client-name" class="label">${localizer.localize("admin.clients.field.clientName")}</label>
            <input id="client-name"
                   name="clientName"
                   type="text"
                   value="${form.clientName()}"
                   class="input w-full"
                   placeholder="${localizer.text("admin.clients.field.clientNamePlaceholder")}"
                   required
                   maxlength="255"
                   autocomplete="off">
        </div>
    </div>

    <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-2">
            <label for="client-application-type" class="label">${localizer.localize("admin.clients.field.applicationType")}</label>
            <select id="client-application-type"
                    name="applicationType"
                    class="select w-full"
                    data-application-type-preset="true"
                    aria-describedby="client-application-type-help">
                @for(OAuth2ApplicationType appType : OAuth2ApplicationType.values())
                    <option value="${appType.name()}" selected="${appType.name().equals(form.applicationType())}">
                        ${localizer.localize("admin.clients.applicationType." + appType.name())}
                    </option>
                @endfor
            </select>
            <p id="client-application-type-help" class="text-xs text-muted-foreground">
                ${localizer.localize("admin.clients.create.presetHint")}
            </p>
        </div>

        <div class="space-y-2">
            <label for="client-description" class="label">${localizer.localize("admin.clients.field.description")}</label>
            <textarea id="client-description"
                      name="description"
                      rows="2"
                      maxlength="${OAuth2Client.MAX_DESCRIPTION_LENGTH}"
                      placeholder="${localizer.text("admin.clients.field.descriptionPlaceholder")}"
                      aria-describedby="client-description-help"
                      class="textarea w-full">${form.description()}</textarea>
            <p id="client-description-help" class="text-xs text-muted-foreground">
                ${localizer.localize("admin.clients.field.descriptionHelp", OAuth2Client.MAX_DESCRIPTION_LENGTH)}
            </p>
        </div>
    </div>

    <div class="field-separator"><hr role="separator" /></div>

    <fieldset class="fieldset">
        <legend data-variant="label">${localizer.localize("admin.clients.field.ownership")}</legend>
        <p>${localizer.localize("admin.clients.field.ownershipHelp")}</p>
        <div role="radiogroup" class="grid gap-3 sm:grid-cols-2">
            <label for="create-ownership-first-party" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="create-ownership-first-party-label">${localizer.localize("admin.clients.ownership.firstParty")}</strong>
                        <span id="create-ownership-first-party-description">${localizer.localize("admin.clients.ownership.firstPartyHelp")}</span>
                    </span>
                    <input type="radio" class="input" id="create-ownership-first-party" name="firstParty" value="true"
                           checked="${form.firstParty()}"
                           aria-labelledby="create-ownership-first-party-label" aria-describedby="create-ownership-first-party-description" />
                </span>
            </label>
            <label for="create-ownership-third-party" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="create-ownership-third-party-label">${localizer.localize("admin.clients.ownership.thirdParty")}</strong>
                        <span id="create-ownership-third-party-description">${localizer.localize("admin.clients.ownership.thirdPartyHelp")}</span>
                    </span>
                    <input type="radio" class="input" id="create-ownership-third-party" name="firstParty" value="false"
                           checked="${!form.firstParty()}"
                           aria-labelledby="create-ownership-third-party-label" aria-describedby="create-ownership-third-party-description" />
                </span>
            </label>
        </div>
    </fieldset>

    <div class="field-separator"><hr role="separator" /></div>

    <fieldset class="fieldset">
        <legend data-variant="label">${localizer.localize("admin.clients.credentials.authMethod.title")}</legend>
        <p>${localizer.localize("admin.clients.credentials.authMethod.description")}</p>
        <div role="radiogroup" class="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            <label for="create-auth-basic" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="create-auth-basic-label" class="break-words">${localizer.localize("admin.clients.authMethod.basic.title")}</strong>
                        <span id="create-auth-basic-description" class="flex flex-col gap-0.5">
                            <span class="font-mono text-[11px] break-all">client_secret_basic</span>
                            <span class="break-words">${localizer.localize("admin.clients.authMethod.basic.desc")}</span>
                        </span>
                    </span>
                    <input type="radio" class="input" id="create-auth-basic" name="authenticationMethod"
                           value="${OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC}"
                           checked="${OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_BASIC.equals(selectedMethod)}"
                           aria-labelledby="create-auth-basic-label" aria-describedby="create-auth-basic-description" />
                </span>
            </label>
            <label for="create-auth-post" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="create-auth-post-label" class="break-words">${localizer.localize("admin.clients.authMethod.post.title")}</strong>
                        <span id="create-auth-post-description" class="flex flex-col gap-0.5">
                            <span class="font-mono text-[11px] break-all">client_secret_post</span>
                            <span class="break-words">${localizer.localize("admin.clients.authMethod.post.desc")}</span>
                        </span>
                    </span>
                    <input type="radio" class="input" id="create-auth-post" name="authenticationMethod"
                           value="${OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_POST}"
                           checked="${OAuth2ClientService.AUTH_METHOD_CLIENT_SECRET_POST.equals(selectedMethod)}"
                           aria-labelledby="create-auth-post-label" aria-describedby="create-auth-post-description" />
                </span>
            </label>
            <label for="create-auth-private-key-jwt" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="create-auth-private-key-jwt-label" class="break-words">${localizer.localize("admin.clients.authMethod.privateKeyJwt.title")}</strong>
                        <span id="create-auth-private-key-jwt-description" class="flex flex-col gap-0.5">
                            <span class="font-mono text-[11px] break-all">private_key_jwt</span>
                            <span class="break-words">${localizer.localize("admin.clients.authMethod.privateKeyJwt.desc")}</span>
                        </span>
                    </span>
                    <input type="radio" class="input" id="create-auth-private-key-jwt" name="authenticationMethod"
                           value="${OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT}"
                           checked="${OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT.equals(selectedMethod)}"
                           aria-labelledby="create-auth-private-key-jwt-label" aria-describedby="create-auth-private-key-jwt-description" />
                </span>
            </label>
            <label for="create-auth-tls" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="create-auth-tls-label" class="break-words">${localizer.localize("admin.clients.authMethod.tlsClientAuth.title")}</strong>
                        <span id="create-auth-tls-description" class="flex flex-col gap-0.5">
                            <span class="font-mono text-[11px] break-all">tls_client_auth</span>
                            <span class="break-words">${localizer.localize("admin.clients.authMethod.tlsClientAuth.desc")}</span>
                        </span>
                    </span>
                    <input type="radio" class="input" id="create-auth-tls" name="authenticationMethod"
                           value="${OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH}"
                           checked="${OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH.equals(selectedMethod)}"
                           aria-labelledby="create-auth-tls-label" aria-describedby="create-auth-tls-description" />
                </span>
            </label>
            <label for="create-auth-self-signed-mtls" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="create-auth-self-signed-mtls-label" class="break-words">${localizer.localize("admin.clients.authMethod.selfSignedMtls.title")}</strong>
                        <span id="create-auth-self-signed-mtls-description" class="flex flex-col gap-0.5">
                            <span class="font-mono text-[11px] break-all">self_signed_tls_client_auth</span>
                            <span class="break-words">${localizer.localize("admin.clients.authMethod.selfSignedMtls.desc")}</span>
                        </span>
                    </span>
                    <input type="radio" class="input" id="create-auth-self-signed-mtls" name="authenticationMethod"
                           value="${OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH}"
                           checked="${OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH.equals(selectedMethod)}"
                           aria-labelledby="create-auth-self-signed-mtls-label" aria-describedby="create-auth-self-signed-mtls-description" />
                </span>
            </label>
            <label for="create-auth-none" class="flex">
                <span class="field" data-orientation="horizontal">
                    <span class="min-w-0">
                        <strong id="create-auth-none-label" class="break-words">${localizer.localize("admin.clients.authMethod.none.title")}</strong>
                        <span id="create-auth-none-description" class="flex flex-col gap-0.5">
                            <span class="font-mono text-[11px] break-all">none</span>
                            <span class="break-words">${localizer.localize("admin.clients.authMethod.none.desc")}</span>
                        </span>
                    </span>
                    <input type="radio" class="input" id="create-auth-none" name="authenticationMethod"
                           value="${OAuth2ClientService.AUTH_METHOD_NONE}"
                           checked="${OAuth2ClientService.AUTH_METHOD_NONE.equals(selectedMethod)}"
                           aria-labelledby="create-auth-none-label" aria-describedby="create-auth-none-description" />
                </span>
            </label>
        </div>

        <div class="pt-2 space-y-4 ${OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT.equals(selectedMethod) ? "" : "hidden"}"
             data-reveal-for-radio="authenticationMethod"
             data-reveal-value="${OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT}"
             data-disable-when-hidden="true">
            <div class="grid gap-4 sm:grid-cols-[1fr_minmax(0,200px)]">
                <div class="space-y-2">
                    <label for="create-jwk-set-url" class="label">${localizer.localize("admin.clients.field.jwkSetUrl")}</label>
                    <input id="create-jwk-set-url"
                           name="jwkSetUrl"
                           type="url"
                           value="${form.jwkSetUrl()}"
                           disabled="${!OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT.equals(selectedMethod)}"
                           placeholder="https://client.example.com/.well-known/jwks.json"
                           class="input w-full font-mono text-xs">
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.jwkSetUrlHelp")}</p>
                </div>
                <div class="space-y-2">
                    <label for="create-signing-alg" class="label">${localizer.localize("admin.clients.field.signingAlg")}</label>
                    <select id="create-signing-alg"
                            name="tokenEndpointAuthSigningAlg"
                            disabled="${!OAuth2ClientService.AUTH_METHOD_PRIVATE_KEY_JWT.equals(selectedMethod)}"
                            class="select w-full font-mono text-xs">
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

        <div class="pt-2 space-y-3 ${OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH.equals(selectedMethod) ? "" : "hidden"}"
             data-reveal-for-radio="authenticationMethod"
             data-reveal-value="${OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH}"
             data-disable-when-hidden="true">
            <div class="space-y-2 max-w-xl">
                <label for="create-subject-dn" class="label">${localizer.localize("admin.clients.field.subjectDn")}</label>
                <input id="create-subject-dn"
                       name="x509CertificateSubjectDn"
                       type="text"
                       value="${form.x509CertificateSubjectDn()}"
                       disabled="${!OAuth2ClientService.AUTH_METHOD_TLS_CLIENT_AUTH.equals(selectedMethod)}"
                       placeholder="CN=payments-service,O=Acme Corp,C=US"
                       class="input w-full font-mono text-xs">
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.subjectDnHelp")}</p>
            </div>
            <div class="flex items-start gap-2.5 rounded-lg border bg-muted/40 p-3 text-xs text-muted-foreground">
                @template.tag.icon(name = "info", className = "size-4 shrink-0 mt-0.5")
                <span>${localizer.localize("admin.clients.mtls.proxyNote")}</span>
            </div>
        </div>

        <div class="pt-2 ${OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH.equals(selectedMethod) ? "" : "hidden"}"
             data-reveal-for-radio="authenticationMethod"
             data-reveal-value="${OAuth2ClientService.AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH}">
            <div class="flex items-start gap-2.5 rounded-lg border bg-muted/40 p-3 text-xs text-muted-foreground">
                @template.tag.icon(name = "info", className = "size-4 shrink-0 mt-0.5")
                <span>${localizer.localize("admin.clients.mtls.selfSignedNote")}</span>
            </div>
        </div>
    </fieldset>

    <div class="border-t pt-5 space-y-4">
        <fieldset class="space-y-2">
            <legend class="label">${localizer.localize("admin.clients.field.grantTypes")}</legend>
            <div class="grid gap-2.5 sm:grid-cols-2">
                <label class="flex items-center gap-2 text-sm text-foreground">
                    <input type="checkbox"
                           class="input shrink-0"
                           name="grantTypes"
                           value="${OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE}"
                           checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE)}">
                    <span class="font-mono text-xs">${localizer.localize("admin.clients.field.grantType.authorizationCode")}</span>
                </label>
                <label class="flex items-center gap-2 text-sm text-foreground">
                    <input type="checkbox"
                           class="input shrink-0"
                           name="grantTypes"
                           value="${OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN}"
                           checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN)}">
                    <span class="font-mono text-xs">${localizer.localize("admin.clients.field.grantType.refreshToken")}</span>
                </label>
                <label class="flex items-center gap-2 text-sm text-foreground">
                    <input type="checkbox"
                           class="input shrink-0"
                           name="grantTypes"
                           value="${OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS}"
                           checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS)}">
                    <span class="font-mono text-xs">${localizer.localize("admin.clients.field.grantType.clientCredentials")}</span>
                </label>
                <label class="flex items-start gap-2 text-sm text-foreground">
                    <input type="checkbox"
                           class="input shrink-0 mt-0.5"
                           name="grantTypes"
                           value="${OAuth2ClientService.GRANT_TYPE_DEVICE_CODE}"
                           checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_DEVICE_CODE)}">
                    <span>
                        <span class="block font-mono text-xs">${localizer.localize("admin.clients.field.grantType.deviceCode")}</span>
                        <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.field.grantType.deviceCodeHelp")}</span>
                    </span>
                </label>
            </div>
        </fieldset>

        <div class="grid gap-4 sm:grid-cols-2">
            <div class="space-y-2">
                <label for="client-redirect-uris" class="label">${localizer.localize("admin.clients.field.redirectUris")}</label>
                <textarea id="client-redirect-uris"
                          name="redirectUris"
                          rows="3"
                          class="textarea w-full font-mono text-xs"
                          aria-describedby="client-redirect-uris-help"
                          placeholder="${localizer.text("admin.clients.field.redirectUrisPlaceholder")}">${form.redirectUrisText()}</textarea>
                <p id="client-redirect-uris-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.urls.redirectUrisHelp")}</p>
            </div>

            <div class="space-y-2">
                <label for="client-scopes" class="label">${localizer.localize("admin.clients.field.scopes")}</label>
                <input id="client-scopes"
                       name="scopes"
                       type="text"
                       value="${form.scopesText()}"
                       class="input w-full font-mono text-xs"
                       aria-describedby="client-scopes-help"
                       placeholder="${localizer.text("admin.clients.field.scopesPlaceholder")}"
                       autocomplete="off">
                <p id="client-scopes-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.scopesHelp")}</p>
            </div>
        </div>
    </div>

    <details class="rounded-lg border border-border bg-muted/20 group" open="${openAdvanced}">
        <summary class="flex items-center justify-between gap-2 px-4 py-3 text-sm font-medium text-foreground list-none cursor-pointer hover:bg-muted/40 rounded-lg">
            <span>${localizer.localize("admin.clients.create.advancedTitle")}</span>
            @template.tag.icon(name = "chevron-down", className = "size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-180")
        </summary>
        <div class="border-t border-border p-4 sm:p-5 space-y-5 bg-card rounded-b-lg">
            <div class="grid gap-4 sm:grid-cols-2">
                <div class="space-y-2">
                    <label for="client-post-logout-uris" class="label">${localizer.localize("admin.clients.field.postLogoutRedirectUris")}</label>
                    <textarea id="client-post-logout-uris"
                              name="postLogoutRedirectUris"
                              rows="2"
                              class="textarea w-full font-mono text-xs"
                              aria-describedby="client-post-logout-uris-help"
                              placeholder="${localizer.text("admin.clients.field.postLogoutRedirectUrisPlaceholder")}">${form.postLogoutRedirectUrisText()}</textarea>
                    <p id="client-post-logout-uris-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.postLogoutRedirectUrisHelp")}</p>
                </div>

                <div class="space-y-2">
                    <label for="client-allowed-origins" class="label">${localizer.localize("admin.clients.field.allowedWebOrigins")}</label>
                    <textarea id="client-allowed-origins"
                              name="allowedWebOrigins"
                              rows="2"
                              class="textarea w-full font-mono text-xs"
                              aria-describedby="client-allowed-origins-help"
                              placeholder="${localizer.text("admin.clients.field.allowedWebOriginsPlaceholder")}">${form.allowedWebOriginsText()}</textarea>
                    <p id="client-allowed-origins-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.allowedWebOriginsHelp")}</p>
                </div>
            </div>

            <div class="grid gap-4 sm:grid-cols-2">
                <div class="space-y-2">
                    <label for="client-login-uri" class="label">${localizer.localize("admin.clients.field.applicationLoginUri")}</label>
                    <input id="client-login-uri"
                           name="applicationLoginUri"
                           type="url"
                           value="${form.applicationLoginUri()}"
                           placeholder="https://app.example.com/login"
                           class="input w-full font-mono text-xs">
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.applicationLoginUriHelp")}</p>
                </div>

                <div class="space-y-2">
                    <label for="client-callback-override" class="label">${localizer.localize("admin.clients.field.nonVerifiableCallback")}</label>
                    <select id="client-callback-override" name="nonVerifiableCallbackOverride" class="select w-full">
                        <option value="inherit" selected="${"inherit".equalsIgnoreCase(form.nonVerifiableCallbackOverride())}">
                            ${localizer.localize("admin.clients.nonVerifiableCallback.inherit", realmDefaultLabel)}
                        </option>
                        <option value="true" selected="${"true".equalsIgnoreCase(form.nonVerifiableCallbackOverride())}">
                            ${localizer.localize("admin.clients.nonVerifiableCallback.always")}
                        </option>
                        <option value="false" selected="${"false".equalsIgnoreCase(form.nonVerifiableCallbackOverride())}">
                            ${localizer.localize("admin.clients.nonVerifiableCallback.skip")}
                        </option>
                    </select>
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.nonVerifiableCallbackHelp")}</p>
                </div>
            </div>

            <fieldset class="space-y-3 border-t pt-4">
                <legend class="label">${localizer.localize("admin.clients.field.security")}</legend>
                <label class="flex items-start gap-2.5 text-sm text-foreground">
                    <input id="create-require-pkce"
                           type="checkbox"
                           class="input shrink-0 mt-0.5"
                           name="requirePkce"
                           value="true"
                           checked="${form.requirePkce()}">
                    <span>
                        <span class="block font-medium">${localizer.localize("admin.clients.field.requirePkce")}</span>
                        <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.field.requirePkceHelp")}</span>
                    </span>
                </label>
                <label class="flex items-start gap-2.5 text-sm text-foreground">
                    <input id="create-require-consent"
                           type="checkbox"
                           class="input shrink-0 mt-0.5"
                           name="requireConsent"
                           value="true"
                           checked="${form.requireConsent() || !form.firstParty()}"
                           disabled="${!form.firstParty()}">
                    <span>
                        <span class="block font-medium">${localizer.localize("admin.clients.field.requireConsent")}</span>
                        <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.field.requireConsentHelp")}</span>
                    </span>
                </label>
                <label class="flex items-start gap-2.5 text-sm text-foreground">
                    <input id="create-include-groups-claim"
                           type="checkbox"
                           class="input shrink-0 mt-0.5"
                           name="includeGroupsClaim"
                           value="true"
                           checked="${form.includeGroupsClaim()}">
                    <span>
                        <span class="block font-medium">${localizer.localize("admin.clients.field.includeGroupsClaim")}</span>
                        <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.field.includeGroupsClaimHelp")}</span>
                    </span>
                </label>
            </fieldset>

            <div class="grid gap-4 sm:grid-cols-2 border-t pt-4">
                <div class="space-y-2">
                    <label for="client-access-ttl" class="label">${localizer.localize("admin.clients.field.accessTokenTtl")}</label>
                    <input id="client-access-ttl"
                           name="accessTokenTtlSeconds"
                           type="number"
                           min="1"
                           value="${form.accessTokenTtlSeconds()}"
                           class="input w-full tabular-nums"
                           required>
                </div>
                <div class="space-y-2">
                    <label for="client-refresh-ttl" class="label">${localizer.localize("admin.clients.field.refreshTokenTtl")}</label>
                    <input id="client-refresh-ttl"
                           name="refreshTokenTtlSeconds"
                           type="number"
                           min="1"
                           value="${form.refreshTokenTtlSeconds()}"
                           class="input w-full tabular-nums"
                           required>
                </div>
            </div>
        </div>
    </details>

    <div class="flex items-center justify-end gap-2 pt-2">
        <a href="/admin/realms/${realm.name()}/clients" class="btn" data-variant="outline">${localizer.localize("common.cancel")}</a>
        <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.create")}</button>
    </div>
</form>
