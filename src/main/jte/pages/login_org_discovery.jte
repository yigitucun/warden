@import java.util.Map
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

!{
    String effectiveRealmBrand = (realmBranding != null && realmBranding.displayName() != null && !realmBranding.displayName().isBlank())
            ? realmBranding.displayName()
            : realmDisplayName;
    Map<String, String> textVars = WardenLocalizer.brandingVars(effectiveRealmBrand, clientName, null, null);
    String resolvedPageTitle = localizer.brandingText(realmBranding, "organization", "pageTitle", "login.org.pageTitle", textVars, effectiveRealmBrand);
    String resolvedTitle = localizer.brandingText(realmBranding, "organization", "title", "login.org.heading", textVars);
    String resolvedSubtitle = (clientName != null && !clientName.isBlank())
            ? localizer.brandingText(realmBranding, "organization", "description", "login.org.subtitleWithClient", textVars, clientName)
            : localizer.brandingText(realmBranding, "organization", "description", "login.org.subtitle", textVars);
}

@template.layout.auth(
    localizer = localizer,
    title = resolvedPageTitle,
    realmName = realmName,
    branding = realmBranding,
    csrfToken = csrfToken,
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            <div class="wb-auth-header space-y-1">
                <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${resolvedTitle}</h1>
                <p class="wb-auth-subtitle text-sm text-muted-foreground">${resolvedSubtitle}</p>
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
                    <label for="org-identifier" class="label">${localizer.brandingText(realmBranding, "organization", "identifierLabel", "login.org.field.identifier", textVars)}</label>
                    <input id="org-identifier"
                           name="identifier"
                           type="text"
                           value="${identifier}"
                           class="input w-full"
                           placeholder="${localizer.brandingText(realmBranding, "organization", "identifierPlaceholder", "login.org.field.identifierPlaceholder", textVars)}"
                           maxlength="254"
                           required
                           autocomplete="organization"
                           autofocus>
                    <p class="text-xs text-muted-foreground">${localizer.localize("login.org.field.identifierHelp")}</p>
                </div>

                <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.brandingText(realmBranding, "organization", "buttonText", "login.org.action.continue", textVars)}
                </button>
            </form>

            @if(allowPersonalLogin)
                <div class="border-t pt-4 text-center">
                    <form method="post" action="/realms/${realmName}/login/organization/clear" class="inline">
                        <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                        <button type="submit"
                                class="wb-auth-link text-sm font-medium text-muted-foreground hover:text-foreground underline-offset-4 hover:underline bg-transparent border-0 p-0 cursor-pointer">
                            ${localizer.brandingText(realmBranding, "organization", "backToLoginText", "login.org.action.backToPersonal", textVars)}
                        </button>
                    </form>
                </div>
            @endif
        </div>
    `
)
