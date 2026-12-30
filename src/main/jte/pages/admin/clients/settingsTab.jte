@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.application.OAuth2ClientService
@import com.yigitucun.warden.client.domain.ClientLoginExperience
@import com.yigitucun.warden.client.domain.OAuth2ApplicationType
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param AdminClientForm form
@param String editErrorMessage = null
@param String statusUpdateMessage = null
@param String deleteErrorMessage = null

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/clients/" + client.id().toString();
    boolean showOrgPromptSection = !ClientLoginExperience.INDIVIDUALS.name().equals(form.loginExperience());
}

<div class="space-y-6">
    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.detail.metadata.title")}</h2>
        <dl class="grid gap-4 lg:grid-cols-2">
            <div class="space-y-1 min-w-0">
                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.clients.field.clientId")}</dt>
                <dd class="flex items-center gap-1.5 min-w-0">
                    <span class="font-mono text-xs text-foreground break-all">${client.clientId()}</span>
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
                </dd>
            </div>
            <div class="space-y-1 min-w-0">
                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.clients.field.id")}</dt>
                <dd class="flex items-center gap-1.5 min-w-0">
                    <span class="font-mono text-xs text-foreground break-all">${client.id().toString()}</span>
                    <button type="button"
                            class="btn shrink-0"
                            data-variant="ghost"
                            data-size="icon-xs"
                            data-copy-value="${client.id().toString()}"
                            data-copied-label="${localizer.text("common.copied")}"
                            aria-label="${localizer.text("common.copy")} ${localizer.text("admin.clients.field.id")}"
                            title="${localizer.text("common.copy")}">
                        @template.tag.icon(name = "copy")
                    </button>
                </dd>
            </div>
            <div class="space-y-1">
                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.createdAt")}</dt>
                <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(client.createdAt())}</dd>
            </div>
            <div class="space-y-1">
                <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.updatedAt")}</dt>
                <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(client.updatedAt())}</dd>
            </div>
        </dl>
    </section>

    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
        <div class="space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.detail.settings.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.detail.settings.description")}</p>
        </div>

        <form method="post" action="${baseUrl}/settings" class="space-y-5">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

            @if(editErrorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${editErrorMessage}</section>
                </div>
            @endif

            <div class="grid gap-4 lg:grid-cols-2">
                <div class="space-y-2">
                    <label for="settings-client-name" class="label">${localizer.localize("admin.clients.field.clientName")}</label>
                    <input id="settings-client-name"
                           name="clientName"
                           type="text"
                           value="${form.clientName()}"
                           class="input w-full"
                           placeholder="${localizer.text("admin.clients.field.clientNamePlaceholder")}"
                           required
                           maxlength="255"
                           autocomplete="off">
                </div>

                <div class="space-y-2">
                    <label for="settings-app-type" class="label">${localizer.localize("admin.clients.field.applicationType")}</label>
                    <select id="settings-app-type" name="applicationType" class="select w-full">
                        <option value="${OAuth2ApplicationType.REGULAR_WEB.name()}" selected="${OAuth2ApplicationType.REGULAR_WEB.name().equals(form.applicationType())}">${localizer.localize("admin.clients.applicationType.REGULAR_WEB")}</option>
                        <option value="${OAuth2ApplicationType.SPA.name()}" selected="${OAuth2ApplicationType.SPA.name().equals(form.applicationType())}">${localizer.localize("admin.clients.applicationType.SPA")}</option>
                        <option value="${OAuth2ApplicationType.NATIVE.name()}" selected="${OAuth2ApplicationType.NATIVE.name().equals(form.applicationType())}">${localizer.localize("admin.clients.applicationType.NATIVE")}</option>
                        <option value="${OAuth2ApplicationType.M2M.name()}" selected="${OAuth2ApplicationType.M2M.name().equals(form.applicationType())}">${localizer.localize("admin.clients.applicationType.M2M")}</option>
                        <option value="${OAuth2ApplicationType.GENERIC.name()}" selected="${OAuth2ApplicationType.GENERIC.name().equals(form.applicationType())}">${localizer.localize("admin.clients.applicationType.GENERIC")}</option>
                    </select>
                </div>
            </div>

            <div class="space-y-2">
                <label for="settings-description" class="label">${localizer.localize("admin.clients.field.description")}</label>
                <textarea id="settings-description"
                          name="description"
                          rows="2"
                          maxlength="${OAuth2Client.MAX_DESCRIPTION_LENGTH}"
                          placeholder="${localizer.text("admin.clients.field.descriptionPlaceholder")}"
                          class="textarea w-full text-sm">${form.description()}</textarea>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.descriptionHelp", OAuth2Client.MAX_DESCRIPTION_LENGTH)}</p>
            </div>

            <div class="field-separator"><hr role="separator" /></div>

            <fieldset class="fieldset">
                <legend data-variant="label">${localizer.localize("admin.clients.field.ownership")}</legend>
                <p>${localizer.localize("admin.clients.field.ownershipHelp")}</p>
                <div role="radiogroup" class="grid gap-3 md:grid-cols-2">
                    <label for="settings-ownership-first-party" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="settings-ownership-first-party-label">${localizer.localize("admin.clients.ownership.firstParty")}</strong>
                                <span id="settings-ownership-first-party-description">${localizer.localize("admin.clients.ownership.firstPartyHelp")}</span>
                            </span>
                            <input type="radio"
                                   class="input"
                                   id="settings-ownership-first-party"
                                   name="firstParty"
                                   value="true"
                                   checked="${form.firstParty()}"
                                   aria-labelledby="settings-ownership-first-party-label"
                                   aria-describedby="settings-ownership-first-party-description" />
                        </span>
                    </label>
                    <label for="settings-ownership-third-party" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="settings-ownership-third-party-label">${localizer.localize("admin.clients.ownership.thirdParty")}</strong>
                                <span id="settings-ownership-third-party-description">${localizer.localize("admin.clients.ownership.thirdPartyHelp")}</span>
                            </span>
                            <input type="radio"
                                   class="input"
                                   id="settings-ownership-third-party"
                                   name="firstParty"
                                   value="false"
                                   checked="${!form.firstParty()}"
                                   aria-labelledby="settings-ownership-third-party-label"
                                   aria-describedby="settings-ownership-third-party-description" />
                        </span>
                    </label>
                </div>
            </fieldset>

            <div class="field-separator"><hr role="separator" /></div>

            <fieldset class="fieldset">
                <legend data-variant="label">${localizer.localize("admin.clients.field.loginExperience")}</legend>
                <p>${localizer.localize("admin.clients.field.loginExperienceHelp")}</p>
                <div role="radiogroup" class="grid gap-3 md:grid-cols-3">
                    <label for="settings-login-exp-individuals" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="settings-login-exp-individuals-label">${localizer.localize("admin.clients.loginExperience.INDIVIDUALS")}</strong>
                                <span id="settings-login-exp-individuals-description">${localizer.localize("admin.clients.loginExperience.INDIVIDUALS.help")}</span>
                            </span>
                            <input type="radio"
                                   class="input"
                                   id="settings-login-exp-individuals"
                                   name="loginExperience"
                                   value="${ClientLoginExperience.INDIVIDUALS.name()}"
                                   checked="${ClientLoginExperience.INDIVIDUALS.name().equals(form.loginExperience())}"
                                   aria-labelledby="settings-login-exp-individuals-label"
                                   aria-describedby="settings-login-exp-individuals-description" />
                        </span>
                    </label>
                    <label for="settings-login-exp-business" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="settings-login-exp-business-label">${localizer.localize("admin.clients.loginExperience.BUSINESS_USERS")}</strong>
                                <span id="settings-login-exp-business-description">${localizer.localize("admin.clients.loginExperience.BUSINESS_USERS.help")}</span>
                            </span>
                            <input type="radio"
                                   class="input"
                                   id="settings-login-exp-business"
                                   name="loginExperience"
                                   value="${ClientLoginExperience.BUSINESS_USERS.name()}"
                                   checked="${ClientLoginExperience.BUSINESS_USERS.name().equals(form.loginExperience())}"
                                   aria-labelledby="settings-login-exp-business-label"
                                   aria-describedby="settings-login-exp-business-description" />
                        </span>
                    </label>
                    <label for="settings-login-exp-both" class="flex">
                        <span class="field" data-orientation="horizontal">
                            <span class="min-w-0">
                                <strong id="settings-login-exp-both-label">${localizer.localize("admin.clients.loginExperience.BOTH")}</strong>
                                <span id="settings-login-exp-both-description">${localizer.localize("admin.clients.loginExperience.BOTH.help")}</span>
                            </span>
                            <input type="radio"
                                   class="input"
                                   id="settings-login-exp-both"
                                   name="loginExperience"
                                   value="${ClientLoginExperience.BOTH.name()}"
                                   checked="${ClientLoginExperience.BOTH.name().equals(form.loginExperience())}"
                                   aria-labelledby="settings-login-exp-both-label"
                                   aria-describedby="settings-login-exp-both-description" />
                        </span>
                    </label>
                </div>
            </fieldset>

            <div class="${showOrgPromptSection ? "" : "hidden"}"
                 data-reveal-any-radio="loginExperience"
                 data-reveal-value="BUSINESS_USERS,BOTH">
                <label for="settings-show-org-prompt" class="flex">
                    <span class="field" data-orientation="horizontal">
                        <span class="min-w-0">
                            <strong id="settings-show-org-prompt-label">${localizer.localize("admin.clients.field.showOrgPrompt")}</strong>
                            <span id="settings-show-org-prompt-description">${localizer.localize("admin.clients.field.showOrgPromptHelp")}</span>
                        </span>
                        <input id="settings-show-org-prompt"
                               type="checkbox"
                               role="switch"
                               class="input"
                               name="showOrgPrompt"
                               value="true"
                               checked="${form.showOrgPrompt()}"
                               aria-labelledby="settings-show-org-prompt-label"
                               aria-describedby="settings-show-org-prompt-description" />
                    </span>
                </label>
            </div>

            <div class="field-separator"><hr role="separator" /></div>

            <div class="max-w-md space-y-2">
                    <label for="settings-callback-override" class="label">${localizer.localize("admin.clients.field.nonVerifiableCallback")}</label>
                    <select id="settings-callback-override" name="nonVerifiableCallbackOverride" class="select w-full">
                        <option value="inherit" selected="${"inherit".equals(form.nonVerifiableCallbackOverride())}">${localizer.localize("admin.clients.nonVerifiableCallback.inherit", realm.requireNonVerifiableCallbackConfirmation() ? localizer.text("common.enabled") : localizer.text("common.disabled"))}</option>
                        <option value="true" selected="${"true".equals(form.nonVerifiableCallbackOverride())}">${localizer.localize("admin.clients.nonVerifiableCallback.always")}</option>
                        <option value="false" selected="${"false".equals(form.nonVerifiableCallbackOverride())}">${localizer.localize("admin.clients.nonVerifiableCallback.skip")}</option>
                    </select>
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.nonVerifiableCallbackHelp")}</p>
            </div>

            <div class="field-separator"><hr role="separator" /></div>

            <div class="grid gap-4 lg:grid-cols-2">
                <fieldset class="space-y-2">
                    <legend class="label">${localizer.localize("admin.clients.field.grantTypes")}</legend>
                    <div class="flex flex-col gap-2">
                        <label class="flex items-center gap-2 text-sm text-foreground">
                            <input type="checkbox" class="input shrink-0" name="grantTypes"
                                   value="${OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE}"
                                   checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_AUTHORIZATION_CODE)}">
                            <span class="font-mono text-xs">${localizer.localize("admin.clients.field.grantType.authorizationCode")}</span>
                        </label>
                        <label class="flex items-center gap-2 text-sm text-foreground">
                            <input type="checkbox" class="input shrink-0" name="grantTypes"
                                   value="${OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN}"
                                   checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_REFRESH_TOKEN)}">
                            <span class="font-mono text-xs">${localizer.localize("admin.clients.field.grantType.refreshToken")}</span>
                        </label>
                        @if(!client.isPublic())
                            <label class="flex items-center gap-2 text-sm text-foreground">
                                <input type="checkbox" class="input shrink-0" name="grantTypes"
                                       value="${OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS}"
                                       checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_CLIENT_CREDENTIALS)}">
                                <span class="font-mono text-xs">${localizer.localize("admin.clients.field.grantType.clientCredentials")}</span>
                            </label>
                        @endif
                        <label class="flex items-start gap-2 text-sm text-foreground">
                            <input type="checkbox" class="input shrink-0 mt-0.5" name="grantTypes"
                                   value="${OAuth2ClientService.GRANT_TYPE_DEVICE_CODE}"
                                   checked="${form.hasGrantType(OAuth2ClientService.GRANT_TYPE_DEVICE_CODE)}">
                            <span>
                                <span class="block font-mono text-xs">${localizer.localize("admin.clients.field.grantType.deviceCode")}</span>
                                <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.field.grantType.deviceCodeHelp")}</span>
                            </span>
                        </label>
                    </div>
                </fieldset>

                <div class="space-y-2">
                    <label for="settings-scopes" class="label">${localizer.localize("admin.clients.field.scopes")}</label>
                    <input id="settings-scopes"
                           name="scopes"
                           type="text"
                           value="${form.scopesText()}"
                           class="input w-full font-mono text-xs"
                           aria-describedby="settings-scopes-help"
                           placeholder="${localizer.text("admin.clients.field.scopesPlaceholder")}"
                           autocomplete="off">
                    <p id="settings-scopes-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.scopesHelp")}</p>
                </div>
            </div>

            <div class="border-t pt-4 space-y-4">
                <fieldset class="space-y-3">
                    <legend class="label">${localizer.localize("admin.clients.field.security")}</legend>
                    <label class="flex items-start gap-2.5 text-sm text-foreground">
                        <input type="checkbox" class="input shrink-0 mt-0.5" name="requirePkce" value="true" checked="${form.requirePkce()}">
                        <span>
                            <span class="block font-medium">${localizer.localize("admin.clients.field.requirePkce")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.field.requirePkceHelp")}</span>
                        </span>
                    </label>
                    <label class="flex items-start gap-2.5 text-sm text-foreground">
                        <input type="checkbox" class="input shrink-0 mt-0.5" name="requireConsent" value="true" checked="${form.requireConsent()}">
                        <span>
                            <span class="block font-medium">${localizer.localize("admin.clients.field.requireConsent")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.field.requireConsentHelp")}</span>
                        </span>
                    </label>
                    <label class="flex items-start gap-2.5 text-sm text-foreground">
                        <input type="checkbox" class="input shrink-0 mt-0.5" name="includeGroupsClaim" value="true" checked="${form.includeGroupsClaim()}">
                        <span>
                            <span class="block font-medium">${localizer.localize("admin.clients.field.includeGroupsClaim")}</span>
                            <span class="block text-xs text-muted-foreground">${localizer.localize("admin.clients.field.includeGroupsClaimHelp")}</span>
                        </span>
                    </label>
                </fieldset>

                <div class="grid gap-4 sm:grid-cols-2 max-w-md">
                    <div class="space-y-2">
                        <label for="settings-access-ttl" class="label">${localizer.localize("admin.clients.field.accessTokenTtl")}</label>
                        <input id="settings-access-ttl" name="accessTokenTtlSeconds" type="number" min="1"
                               value="${form.accessTokenTtlSeconds()}" class="input w-full tabular-nums" required>
                    </div>
                    <div class="space-y-2">
                        <label for="settings-refresh-ttl" class="label">${localizer.localize("admin.clients.field.refreshTokenTtl")}</label>
                        <input id="settings-refresh-ttl" name="refreshTokenTtlSeconds" type="number" min="1"
                               value="${form.refreshTokenTtlSeconds()}" class="input w-full tabular-nums" required>
                    </div>
                </div>
            </div>

            <div class="flex items-center justify-end pt-2">
                <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
            </div>
        </form>
    </section>

    <div class="space-y-3 pt-2">
        <div class="space-y-0.5">
            <h2 class="text-base font-semibold tracking-tight text-destructive">${localizer.localize("admin.clients.detail.danger.title")}</h2>
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.detail.danger.sectionDescription")}</p>
        </div>

        <div class="space-y-3">
            @template.pages.admin.clients.statusSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                client = client,
                statusUpdateMessage = statusUpdateMessage
            )

            @template.pages.admin.clients.dangerSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                client = client,
                deleteErrorMessage = deleteErrorMessage
            )
        </div>
    </div>
</div>
