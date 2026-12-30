@import java.util.List
@import com.yigitucun.warden.account.web.AccountLinkedIdentityView
@import com.yigitucun.warden.idp.domain.IdentityProvider
@import com.yigitucun.warden.mfa.domain.UserTrustedDevice
@import com.yigitucun.warden.oauth2.application.UserConsentSummary
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.session.domain.UserSession
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param Realm realm
@param String realmName
@param String realmDisplayName
@param User user
@param String activeTab
@param String profileTab = "general"
@param boolean mfaEnabled = false
@param String providerLabel = "Database"
@param String currentLanguage = "en"
@param List<UserSession> activeSessions = List.of()
@param List<UserTrustedDevice> trustedDevices = List.of()
@param List<UserConsentSummary> connectedApps = List.of()
@param boolean showLinkedIdentitiesSection = false
@param List<AccountLinkedIdentityView> linkedIdentities = List.of()
@param List<IdentityProvider> availableIdentityProviders = List.of()
@param String linkedIdentitiesStatusMessage = null
@param String linkedIdentitiesErrorMessage = null
@param String sessionQuery = ""
@param String currentSessionId = ""
@param String csrfHeaderName
@param String csrfParameterName
@param String csrfToken
@param boolean canAccessAdminConsole = false
@param String adminConsoleUrl = "/admin"
@param String email = ""
@param String firstName = ""
@param String lastName = ""
@param String profileErrorMessage = null
@param String profileStatusMessage = null
@param String sessionsStatusMessage = null
@param String trustedDevicesStatusMessage = null
@param String connectedAppsStatusMessage = null

!{String fullName = ((user.firstName() != null ? user.firstName() : "") + " " + (user.lastName() != null ? user.lastName() : "")).trim();}
!{String displayName = !fullName.isEmpty() ? fullName : user.username();}
!{String initial = displayName != null && !displayName.isEmpty() ? displayName.substring(0, 1).toUpperCase() : "?";}

@template.layout.account(
    localizer = localizer,
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    user = user,
    pageTitle = localizer.text("account.profile.title"),
    csrfHeaderName = csrfHeaderName,
    csrfParameterName = csrfParameterName,
    csrfToken = csrfToken,
    canAccessAdminConsole = canAccessAdminConsole,
    adminConsoleUrl = adminConsoleUrl,
    content = @`
        <div class="w-full space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("account.profile.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("account.profile.description")}</p>
            </div>

            @template.pages.account.tabs(
                localizer = localizer,
                realmName = realmName,
                activeAccountTab = profileTab
            )

            @if("general".equals(profileTab))
                <div class="w-full space-y-6">
                    @if(!mfaEnabled)
                        <div role="status" class="alert warden-alert-warning">
                            @template.tag.icon(name = "alert-triangle", className = "size-4 shrink-0 warden-alert-warning-icon")
                            <h2>${localizer.localize("account.mfa.noticeTitle")}</h2>
                            <section class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                                <p>${localizer.localize("account.mfa.noticeDescription")}</p>
                                <a href="/realms/${realmName}/account/security" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                                    ${localizer.localize("account.mfa.noticeAction")}
                                </a>
                            </section>
                        </div>
                    @endif

                    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
                        <div class="flex items-center justify-between gap-4">
                            <div class="flex items-center gap-3.5 min-w-0">
                                <span class="avatar size-12" aria-hidden="true">
                                    <span class="text-base font-semibold text-foreground">${initial}</span>
                                </span>
                                <div class="min-w-0 space-y-0.5">
                                    <p class="text-sm font-semibold text-foreground truncate">${displayName}</p>
                                    <p class="font-mono text-xs text-muted-foreground truncate">${user.username()}</p>
                                </div>
                            </div>
                            <span class="badge shrink-0" data-variant="secondary">${providerLabel}</span>
                        </div>

                        <div class="border-t pt-5">
                            @template.pages.account.profileForm(
                                localizer = localizer,
                                realmName = realmName,
                                user = user,
                                csrfParameterName = csrfParameterName,
                                csrfToken = csrfToken,
                                email = email,
                                firstName = firstName,
                                lastName = lastName,
                                profileErrorMessage = profileErrorMessage,
                                profileStatusMessage = profileStatusMessage
                            )
                        </div>
                    </section>

                    @if(showLinkedIdentitiesSection)
                        @template.pages.account.linkedIdentitiesSection(
                            localizer = localizer,
                            realm = realm,
                            realmName = realmName,
                            csrfParameterName = csrfParameterName,
                            csrfToken = csrfToken,
                            linkedIdentities = linkedIdentities,
                            availableIdentityProviders = availableIdentityProviders,
                            linkedIdentitiesStatusMessage = linkedIdentitiesStatusMessage,
                            linkedIdentitiesErrorMessage = linkedIdentitiesErrorMessage
                        )
                    @endif

                    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                        <div class="space-y-1">
                            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.theme.title")}</h2>
                            <p class="text-sm text-muted-foreground">${localizer.localize("account.theme.description")}</p>
                        </div>
                        <div class="grid gap-4 grid-cols-1 sm:grid-cols-3">
                            <button type="button"
                                    data-theme-set="system"
                                    data-selected="false"
                                    aria-pressed="false"
                                    class="group rounded-xl border p-3 text-left transition-all hover:border-foreground/40 data-[selected=true]:border-foreground data-[selected=true]:ring-2 data-[selected=true]:ring-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                                <div class="mb-2.5 h-20 rounded-lg border overflow-hidden grid grid-cols-2" aria-hidden="true">
                                    <div class="warden-theme-thumb-light p-2 space-y-1.5">
                                        <div class="h-2 w-10 rounded warden-theme-thumb-light-bar"></div>
                                        <div class="h-2 w-14 rounded warden-theme-thumb-light-muted"></div>
                                        <div class="h-5 w-full rounded warden-theme-thumb-light-muted border"></div>
                                    </div>
                                    <div class="warden-theme-thumb-dark p-2 space-y-1.5">
                                        <div class="h-2 w-10 rounded warden-theme-thumb-dark-bar"></div>
                                        <div class="h-2 w-14 rounded warden-theme-thumb-dark-muted"></div>
                                        <div class="h-5 w-full rounded warden-theme-thumb-dark-muted border"></div>
                                    </div>
                                </div>
                                <span class="text-sm font-medium text-foreground">${localizer.localize("account.theme.system")}</span>
                            </button>

                            <button type="button"
                                    data-theme-set="light"
                                    data-selected="false"
                                    aria-pressed="false"
                                    class="group rounded-xl border p-3 text-left transition-all hover:border-foreground/40 data-[selected=true]:border-foreground data-[selected=true]:ring-2 data-[selected=true]:ring-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                                <div class="mb-2.5 h-20 rounded-lg border warden-theme-thumb-light p-2.5 space-y-1.5" aria-hidden="true">
                                    <div class="h-2 w-14 rounded warden-theme-thumb-light-bar"></div>
                                    <div class="h-2 w-24 rounded warden-theme-thumb-light-muted"></div>
                                    <div class="h-6 w-full rounded warden-theme-thumb-light-muted border"></div>
                                </div>
                                <span class="text-sm font-medium text-foreground">${localizer.localize("account.theme.light")}</span>
                            </button>

                            <button type="button"
                                    data-theme-set="dark"
                                    data-selected="false"
                                    aria-pressed="false"
                                    class="group rounded-xl border p-3 text-left transition-all hover:border-foreground/40 data-[selected=true]:border-foreground data-[selected=true]:ring-2 data-[selected=true]:ring-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                                <div class="mb-2.5 h-20 rounded-lg border warden-theme-thumb-dark p-2.5 space-y-1.5" aria-hidden="true">
                                    <div class="h-2 w-14 rounded warden-theme-thumb-dark-bar"></div>
                                    <div class="h-2 w-24 rounded warden-theme-thumb-dark-muted"></div>
                                    <div class="h-6 w-full rounded warden-theme-thumb-dark-muted border"></div>
                                </div>
                                <span class="text-sm font-medium text-foreground">${localizer.localize("account.theme.dark")}</span>
                            </button>
                        </div>
                    </section>

                    <section class="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                        <div class="space-y-1 min-w-0">
                            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.language.title")}</h2>
                            <p class="text-sm text-muted-foreground">${localizer.localize("account.language.description")}</p>
                        </div>
                        <form method="post"
                              action="/realms/${realmName}/account/preferences/language"
                              hx-boost="false"
                              class="shrink-0 w-full sm:w-48">
                            <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                            <label for="account-language-select" class="sr-only">${localizer.localize("account.language.label")}</label>
                            <select id="account-language-select"
                                    name="language"
                                    data-auto-submit="true"
                                    class="select w-full">
                                <option value="en" selected="${"en".equals(currentLanguage)}">${localizer.localize("account.language.en")}</option>
                                <option value="tr" selected="${"tr".equals(currentLanguage)}">${localizer.localize("account.language.tr")}</option>
                            </select>
                        </form>
                    </section>

                    <section class="rounded-xl border bg-card p-5 sm:p-6 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                        <div class="space-y-1 min-w-0">
                            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.session.title")}</h2>
                            <p class="text-sm text-muted-foreground">${localizer.localize("account.session.description")}</p>
                        </div>
                        <form method="post"
                              action="/realms/${realmName}/logout"
                              hx-boost="false"
                              class="shrink-0">
                            <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                            <button type="submit" class="btn whitespace-nowrap" data-variant="outline">
                                @template.tag.icon(name = "log-out", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.header.signOut")}</span>
                            </button>
                        </form>
                    </section>
                </div>
            @elseif("apps".equals(profileTab))
                @template.pages.account.connectedAppsSection(
                    localizer = localizer,
                    realmName = realmName,
                    csrfParameterName = csrfParameterName,
                    csrfToken = csrfToken,
                    connectedApps = connectedApps,
                    connectedAppsStatusMessage = connectedAppsStatusMessage
                )
            @else
                <div class="w-full space-y-4">
                    <form method="get"
                          action="/realms/${realmName}/account"
                          class="flex flex-col gap-2 sm:flex-row sm:items-center">
                        <input type="hidden" name="tab" value="sessions">
                        <label for="account-sessions-search" class="sr-only">${localizer.localize("account.sessions.search.placeholder")}</label>
                        <input id="account-sessions-search"
                               type="search"
                               name="q"
                               value="${sessionQuery}"
                               placeholder="${localizer.text("account.sessions.search.placeholder")}"
                               class="input w-full sm:max-w-sm">
                        <div class="flex items-center gap-2">
                            <button type="submit" class="btn" data-variant="outline">${localizer.localize("account.sessions.search.apply")}</button>
                            <a href="/realms/${realmName}/account?tab=sessions" class="btn" data-variant="ghost">
                                ${localizer.localize("account.sessions.search.reset")}
                            </a>
                        </div>
                    </form>

                    @template.pages.account.sessionsSection(
                        localizer = localizer,
                        realmName = realmName,
                        csrfParameterName = csrfParameterName,
                        csrfToken = csrfToken,
                        activeSessions = activeSessions,
                        currentSessionId = currentSessionId,
                        sessionsStatusMessage = sessionsStatusMessage
                    )

                    @template.pages.account.trustedDevicesSection(
                        localizer = localizer,
                        realmName = realmName,
                        csrfParameterName = csrfParameterName,
                        csrfToken = csrfToken,
                        trustedDevices = trustedDevices,
                        trustedDevicesStatusMessage = trustedDevicesStatusMessage
                    )
                </div>
            @endif
        </div>
    `
)
