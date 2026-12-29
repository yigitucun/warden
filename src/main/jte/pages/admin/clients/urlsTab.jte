@import com.yigitucun.warden.admin.web.AdminClientForm
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param AdminClientForm form
@param String urlsErrorMessage = null

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/clients/" + client.id().toString();
    boolean hasIos = !form.iosTeamId().isBlank() || !form.iosBundleId().isBlank();
    boolean hasAndroid = !form.androidPackageName().isBlank() || !form.androidSha256FingerprintsText().isBlank();
    boolean errorMentionsAndroid = urlsErrorMessage != null && urlsErrorMessage.toLowerCase(java.util.Locale.ROOT).contains("android");
    String activePlatform = (errorMentionsAndroid || (!hasIos && hasAndroid)) ? "android" : "ios";
}

<section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.urls.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.urls.description")}</p>
    </div>

    <form method="post" action="${baseUrl}/urls" class="space-y-5">
        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

        @if(urlsErrorMessage != null)
            <div role="alert" class="alert" data-variant="destructive">
                @template.tag.icon(name = "alert-circle")
                <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                <section>${urlsErrorMessage}</section>
            </div>
        @endif

        <div class="space-y-2">
            <label for="urls-redirect-uris" class="label">${localizer.localize("admin.clients.field.redirectUris")}</label>
            <textarea id="urls-redirect-uris"
                      name="redirectUris"
                      rows="4"
                      class="textarea w-full font-mono text-xs"
                      aria-describedby="urls-redirect-uris-help"
                      placeholder="${localizer.text("admin.clients.field.redirectUrisPlaceholder")}">${form.redirectUrisText()}</textarea>
            <p id="urls-redirect-uris-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.urls.redirectUrisHelp")}</p>
        </div>

        <div class="space-y-2">
            <label for="urls-post-logout-uris" class="label">${localizer.localize("admin.clients.field.postLogoutRedirectUris")}</label>
            <textarea id="urls-post-logout-uris"
                      name="postLogoutRedirectUris"
                      rows="3"
                      class="textarea w-full font-mono text-xs"
                      aria-describedby="urls-post-logout-uris-help"
                      placeholder="${localizer.text("admin.clients.field.postLogoutRedirectUrisPlaceholder")}">${form.postLogoutRedirectUrisText()}</textarea>
            <p id="urls-post-logout-uris-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.postLogoutRedirectUrisHelp")}</p>
        </div>

        <div class="border-t pt-4 space-y-4">
            <div class="max-w-xl space-y-2">
                <label for="urls-backchannel-logout-uri" class="label">${localizer.localize("admin.clients.field.backchannelLogoutUri")}</label>
                <input id="urls-backchannel-logout-uri"
                       name="backchannelLogoutUri"
                       type="url"
                       maxlength="1000"
                       value="${form.backchannelLogoutUri()}"
                       class="input w-full font-mono text-xs"
                       aria-describedby="urls-backchannel-logout-uri-help"
                       placeholder="${localizer.text("admin.clients.field.backchannelLogoutUriPlaceholder")}"
                       autocomplete="off">
                <p id="urls-backchannel-logout-uri-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.backchannelLogoutUriHelp")}</p>
            </div>

            <div class="max-w-xl">
                <label for="urls-backchannel-logout-session-required" class="flex">
                    <span class="field" data-orientation="horizontal">
                        <span class="min-w-0">
                            <strong id="urls-backchannel-logout-session-required-label">${localizer.localize("admin.clients.field.backchannelLogoutSessionRequired")}</strong>
                            <span id="urls-backchannel-logout-session-required-description">${localizer.localize("admin.clients.field.backchannelLogoutSessionRequiredHelp")}</span>
                        </span>
                        <input id="urls-backchannel-logout-session-required"
                               type="checkbox"
                               role="switch"
                               class="input"
                               name="backchannelLogoutSessionRequired"
                               value="true"
                               checked="${form.backchannelLogoutSessionRequired()}"
                               aria-labelledby="urls-backchannel-logout-session-required-label"
                               aria-describedby="urls-backchannel-logout-session-required-description" />
                    </span>
                </label>
            </div>
        </div>

        <div class="border-t pt-4 space-y-2">
            <label for="urls-allowed-web-origins" class="label">${localizer.localize("admin.clients.field.allowedWebOrigins")}</label>
            <textarea id="urls-allowed-web-origins"
                      name="allowedWebOrigins"
                      rows="3"
                      class="textarea w-full font-mono text-xs"
                      aria-describedby="urls-allowed-web-origins-help"
                      placeholder="${localizer.text("admin.clients.field.allowedWebOriginsPlaceholder")}">${form.allowedWebOriginsText()}</textarea>
            <p id="urls-allowed-web-origins-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.allowedWebOriginsHelp")}</p>
        </div>

        <div class="border-t pt-4">
            <div class="max-w-xl space-y-2">
                <label for="urls-login-uri" class="label">${localizer.localize("admin.clients.field.applicationLoginUri")}</label>
                <input id="urls-login-uri"
                       name="applicationLoginUri"
                       type="url"
                       value="${form.applicationLoginUri()}"
                       class="input w-full font-mono text-xs"
                       aria-describedby="urls-login-uri-help"
                       placeholder="https://app.example.com/login"
                       autocomplete="off">
                <p id="urls-login-uri-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.field.applicationLoginUriHelp")}</p>
            </div>
        </div>

        <div class="border-t pt-5 space-y-4" data-app-ids-root>
            <div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between min-w-0">
                <div class="space-y-1 min-w-0">
                    <h3 class="text-sm font-semibold text-foreground">${localizer.localize("admin.clients.appIds.title")}</h3>
                    <p class="text-xs text-muted-foreground break-words">${localizer.localize("admin.clients.appIds.description")}</p>
                </div>

                <div role="tablist"
                     aria-label="${localizer.text("admin.clients.appIds.title")}"
                     class="inline-flex items-center rounded-lg border border-border bg-muted/50 p-0.5 shrink-0 self-start">
                    <button type="button"
                            role="tab"
                            id="app-ids-tab-ios"
                            aria-controls="app-ids-panel-ios"
                            aria-selected="${"ios".equals(activePlatform) ? "true" : "false"}"
                            data-app-ids-tab="ios"
                            data-active="${"ios".equals(activePlatform) ? "true" : "false"}"
                            class="segmented-pill">
                        iOS
                    </button>
                    <button type="button"
                            role="tab"
                            id="app-ids-tab-android"
                            aria-controls="app-ids-panel-android"
                            aria-selected="${"android".equals(activePlatform) ? "true" : "false"}"
                            data-app-ids-tab="android"
                            data-active="${"android".equals(activePlatform) ? "true" : "false"}"
                            class="segmented-pill">
                        Android
                    </button>
                </div>
            </div>

            <div id="app-ids-panel-ios"
                 role="tabpanel"
                 aria-labelledby="app-ids-tab-ios"
                 data-app-ids-panel="ios"
                 class="grid gap-4 sm:grid-cols-2 ${"ios".equals(activePlatform) ? "" : "hidden"}">
                <div class="space-y-2 min-w-0">
                    <label for="urls-ios-team-id" class="label">${localizer.localize("admin.clients.appIds.ios.teamId")}</label>
                    <input id="urls-ios-team-id"
                           name="iosTeamId"
                           type="text"
                           value="${form.iosTeamId()}"
                           maxlength="32"
                           class="input w-full font-mono text-xs"
                           aria-describedby="urls-ios-team-id-help"
                           placeholder="AB12CD34EF"
                           autocomplete="off">
                    <p id="urls-ios-team-id-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.appIds.ios.teamIdHelp")}</p>
                </div>

                <div class="space-y-2 min-w-0">
                    <label for="urls-ios-bundle-id" class="label">${localizer.localize("admin.clients.appIds.ios.bundleId")}</label>
                    <input id="urls-ios-bundle-id"
                           name="iosBundleId"
                           type="text"
                           value="${form.iosBundleId()}"
                           maxlength="255"
                           class="input w-full font-mono text-xs"
                           aria-describedby="urls-ios-bundle-id-help"
                           placeholder="com.example.app"
                           autocomplete="off">
                    <p id="urls-ios-bundle-id-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.appIds.ios.bundleIdHelp")}</p>
                </div>
            </div>

            <div id="app-ids-panel-android"
                 role="tabpanel"
                 aria-labelledby="app-ids-tab-android"
                 data-app-ids-panel="android"
                 class="space-y-4 ${"android".equals(activePlatform) ? "" : "hidden"}">
                <div class="max-w-xl space-y-2">
                    <label for="urls-android-package-name" class="label">${localizer.localize("admin.clients.appIds.android.packageName")}</label>
                    <input id="urls-android-package-name"
                           name="androidPackageName"
                           type="text"
                           value="${form.androidPackageName()}"
                           maxlength="255"
                           class="input w-full font-mono text-xs"
                           aria-describedby="urls-android-package-name-help"
                           placeholder="com.example.app"
                           autocomplete="off">
                    <p id="urls-android-package-name-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.appIds.android.packageNameHelp")}</p>
                </div>

                <div class="space-y-2">
                    <label for="urls-android-fingerprints" class="label">${localizer.localize("admin.clients.appIds.android.fingerprints")}</label>
                    <textarea id="urls-android-fingerprints"
                              name="androidSha256Fingerprints"
                              rows="3"
                              class="textarea w-full font-mono text-xs"
                              aria-describedby="urls-android-fingerprints-help"
                              placeholder="AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99">${form.androidSha256FingerprintsText()}</textarea>
                    <p id="urls-android-fingerprints-help" class="text-xs text-muted-foreground">${localizer.localize("admin.clients.appIds.android.fingerprintsHelp")}</p>
                </div>
            </div>
        </div>

        <div class="flex items-center justify-end pt-2">
            <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
        </div>
    </form>
</section>
