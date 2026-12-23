@import java.util.List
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
@param List<UserConsentSummary> connectedApps = List.of()
@param String sessionQuery = ""
@param String currentSessionId = ""
@param String csrfHeaderName
@param String csrfParameterName
@param String csrfToken
@param boolean canAccessAdminConsole = false
@param String email = ""
@param String firstName = ""
@param String lastName = ""
@param String profileErrorMessage = null
@param String profileStatusMessage = null
@param String passwordErrorMessage = null
@param String passwordStatusMessage = null
@param String sessionsStatusMessage = null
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
    activeTab = activeTab,
    csrfHeaderName = csrfHeaderName,
    csrfParameterName = csrfParameterName,
    csrfToken = csrfToken,
    canAccessAdminConsole = canAccessAdminConsole,
    content = @`
        <div class="w-full space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("account.profile.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("account.profile.description")}</p>
            </div>

            <nav aria-label="${localizer.text("account.nav.label")}" class="border-b overflow-x-auto">
                <div class="flex items-center gap-6 min-w-max">
                    <a href="/realms/${realmName}/account?tab=general"
                       aria-current="${"general".equals(profileTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"general".equals(profileTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("account.tabs.general")}
                    </a>
                    <a href="/realms/${realmName}/account?tab=sessions"
                       aria-current="${"sessions".equals(profileTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"sessions".equals(profileTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("account.tabs.sessions")}
                    </a>
                    <a href="/realms/${realmName}/account?tab=apps"
                       aria-current="${"apps".equals(profileTab) ? "page" : null}"
                       class="pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${"apps".equals(profileTab) ? "border-foreground text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}">
                        ${localizer.localize("account.tabs.connectedApps")}
                    </a>
                </div>
            </nav>

            @if("general".equals(profileTab))
                <div class="w-full space-y-6">
                    @if(!mfaEnabled)
                        <div role="status" class="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                            <div class="flex items-start gap-3 min-w-0">
                                @template.tag.icon(name = "alert-triangle", className = "size-5 shrink-0 text-amber-600 dark:text-amber-400 mt-0.5")
                                <div class="space-y-0.5 min-w-0">
                                    <p class="text-sm font-semibold text-foreground">${localizer.localize("account.mfa.noticeTitle")}</p>
                                    <p class="text-sm text-muted-foreground">${localizer.localize("account.mfa.noticeDescription")}</p>
                                </div>
                            </div>
                            <a href="/realms/${realmName}/account/security" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                                ${localizer.localize("account.mfa.noticeAction")}
                            </a>
                        </div>
                    @endif

                    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-6">
                        <div class="flex flex-col gap-5 sm:flex-row sm:items-start">
                            <div class="flex size-14 shrink-0 items-center justify-center rounded-full bg-muted text-xl font-semibold text-foreground" aria-hidden="true">
                                ${initial}
                            </div>
                            <dl class="grid flex-1 gap-4 grid-cols-1 sm:grid-cols-2 min-w-0">
                                <div class="space-y-1 min-w-0">
                                    <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("account.profile.summary.name")}</dt>
                                    <dd class="text-sm font-medium text-foreground truncate">${displayName}</dd>
                                </div>
                                <div class="space-y-1 min-w-0">
                                    <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("account.profile.summary.email")}</dt>
                                    <dd class="flex flex-wrap items-center gap-2 min-w-0">
                                        <span class="text-sm text-foreground break-all">${user.email() != null && !user.email().isBlank() ? user.email() : "—"}</span>
                                        @if(user.email() != null && !user.email().isBlank())
                                            @if(user.emailVerified())
                                                <span class="badge" data-variant="outline">${localizer.localize("account.profile.badge.verified")}</span>
                                            @else
                                                <span class="badge" data-variant="secondary">${localizer.localize("account.profile.badge.unverified")}</span>
                                            @endif
                                        @endif
                                    </dd>
                                </div>
                                <div class="space-y-1 min-w-0">
                                    <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("account.profile.summary.username")}</dt>
                                    <dd class="font-mono text-xs text-foreground truncate">${user.username()}</dd>
                                </div>
                                <div class="space-y-1 min-w-0">
                                    <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("account.profile.summary.provider")}</dt>
                                    <dd class="text-sm text-foreground truncate">${providerLabel}</dd>
                                </div>
                            </dl>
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

                    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                        <div class="space-y-1">
                            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.profile.passwordSection.title")}</h2>
                            <p class="text-sm text-muted-foreground">${localizer.localize("account.profile.passwordSection.description")}</p>
                        </div>
                        @template.pages.account.passwordForm(
                            localizer = localizer,
                            realm = realm,
                            realmName = realmName,
                            csrfParameterName = csrfParameterName,
                            csrfToken = csrfToken,
                            passwordErrorMessage = passwordErrorMessage,
                            passwordStatusMessage = passwordStatusMessage
                        )
                    </section>

                    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                        <div class="space-y-1">
                            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("account.mfa.card.title")}</h2>
                            <p class="text-sm text-muted-foreground">${localizer.localize("account.mfa.card.description")}</p>
                        </div>
                        <div class="rounded-lg border p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                            <div class="flex items-center gap-3 min-w-0">
                                <div class="flex size-9 shrink-0 items-center justify-center rounded-md border bg-muted/40 text-foreground">
                                    @template.tag.icon(name = "shield", className = "size-4 shrink-0")
                                </div>
                                <div class="space-y-0.5 min-w-0">
                                    <div class="flex flex-wrap items-center gap-2">
                                        <p class="text-sm font-medium text-foreground">${localizer.localize("account.mfa.card.appTitle")}</p>
                                        @if(mfaEnabled)
                                            <span class="badge" data-variant="outline">${localizer.localize("account.mfa.card.enrolled")}</span>
                                        @else
                                            <span class="badge" data-variant="secondary">${localizer.localize("account.mfa.card.notEnrolled")}</span>
                                        @endif
                                    </div>
                                    <p class="text-xs text-muted-foreground">${localizer.localize("account.mfa.card.appSubtitle")}</p>
                                </div>
                            </div>
                            <a href="/realms/${realmName}/account/security" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                                @if(mfaEnabled)
                                    <span>${localizer.localize("account.mfa.card.manageAction")}</span>
                                @else
                                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                                    <span>${localizer.localize("account.mfa.card.addAction")}</span>
                                @endif
                            </a>
                        </div>
                    </section>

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
                                    <div class="bg-white p-2 space-y-1.5">
                                        <div class="h-2 w-10 rounded bg-zinc-200"></div>
                                        <div class="h-2 w-14 rounded bg-zinc-100"></div>
                                        <div class="h-5 w-full rounded bg-zinc-100 border border-zinc-200"></div>
                                    </div>
                                    <div class="bg-zinc-950 p-2 space-y-1.5">
                                        <div class="h-2 w-10 rounded bg-zinc-700"></div>
                                        <div class="h-2 w-14 rounded bg-zinc-800"></div>
                                        <div class="h-5 w-full rounded bg-zinc-900 border border-zinc-800"></div>
                                    </div>
                                </div>
                                <span class="text-sm font-medium text-foreground">${localizer.localize("account.theme.system")}</span>
                            </button>

                            <button type="button"
                                    data-theme-set="light"
                                    data-selected="false"
                                    aria-pressed="false"
                                    class="group rounded-xl border p-3 text-left transition-all hover:border-foreground/40 data-[selected=true]:border-foreground data-[selected=true]:ring-2 data-[selected=true]:ring-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                                <div class="mb-2.5 h-20 rounded-lg border bg-white p-2.5 space-y-1.5" aria-hidden="true">
                                    <div class="h-2 w-14 rounded bg-zinc-300"></div>
                                    <div class="h-2 w-24 rounded bg-zinc-200"></div>
                                    <div class="h-6 w-full rounded bg-zinc-100 border border-zinc-200"></div>
                                </div>
                                <span class="text-sm font-medium text-foreground">${localizer.localize("account.theme.light")}</span>
                            </button>

                            <button type="button"
                                    data-theme-set="dark"
                                    data-selected="false"
                                    aria-pressed="false"
                                    class="group rounded-xl border p-3 text-left transition-all hover:border-foreground/40 data-[selected=true]:border-foreground data-[selected=true]:ring-2 data-[selected=true]:ring-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                                <div class="mb-2.5 h-20 rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 space-y-1.5" aria-hidden="true">
                                    <div class="h-2 w-14 rounded bg-zinc-700"></div>
                                    <div class="h-2 w-24 rounded bg-zinc-800"></div>
                                    <div class="h-6 w-full rounded bg-zinc-900 border border-zinc-800"></div>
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
                </div>
            @endif
        </div>
    `
)
