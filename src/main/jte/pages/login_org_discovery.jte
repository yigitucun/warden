@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String csrfParameterName
@param String csrfToken
@param String errorMessage = null
@param String identifier = ""
@param String clientName = null
@param boolean allowPersonalLogin = true

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("login.org.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    csrfToken = csrfToken,
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            <div class="space-y-1">
                <h1 class="text-lg font-semibold tracking-tight text-foreground truncate">${localizer.localize("login.org.heading")}</h1>
                @if(clientName != null && !clientName.isBlank())
                    <p class="text-sm text-muted-foreground">${localizer.localize("login.org.subtitleWithClient", clientName)}</p>
                @else
                    <p class="text-sm text-muted-foreground">${localizer.localize("login.org.subtitle")}</p>
                @endif
            </div>

            @if(errorMessage != null && !errorMessage.isBlank())
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("login.error.title")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/login/organization" class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

                <div class="space-y-2">
                    <label for="org-identifier" class="label">${localizer.localize("login.org.field.identifier")}</label>
                    <input id="org-identifier"
                           name="identifier"
                           type="text"
                           value="${identifier}"
                           class="input w-full"
                           placeholder="${localizer.text("login.org.field.identifierPlaceholder")}"
                           maxlength="254"
                           required
                           autocomplete="organization"
                           autofocus>
                    <p class="text-xs text-muted-foreground">${localizer.localize("login.org.field.identifierHelp")}</p>
                </div>

                <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("login.org.action.continue")}
                </button>
            </form>

            @if(allowPersonalLogin)
                <div class="border-t pt-4 text-center">
                    <form method="post" action="/realms/${realmName}/login/organization/clear" class="inline">
                        <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                        <button type="submit"
                                class="text-sm font-medium text-muted-foreground hover:text-foreground underline-offset-4 hover:underline bg-transparent border-0 p-0 cursor-pointer">
                            ${localizer.localize("login.org.action.backToPersonal")}
                        </button>
                    </form>
                </div>
            @endif
        </div>
    `
)
