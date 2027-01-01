@import com.yigitucun.warden.attackprotection.domain.BotDetectionProvider
@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String csrfParameterName
@param String csrfToken
@param String email = ""
@param String displayName = ""
@param String note = ""
@param boolean submitted = false
@param String errorMessage = null
@param boolean turnstileRequired = false
@param String turnstileSiteKey = null
@param String turnstileAction = "signup"
@param BotDetectionProvider botProvider = null
@param String altchaChallengeJson = null

!{
    String effectiveRealmBrand = localizer.effectiveBrandName(realmBranding, realmDisplayName);
}

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("waitlist.pageTitle", effectiveRealmBrand),
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    branding = realmBranding,
    maxWidthClass = "max-w-md",
    includeTurnstile = turnstileRequired && botProvider == null && turnstileSiteKey != null && !turnstileSiteKey.isBlank(),
    botProvider = turnstileRequired ? botProvider : null,
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            <div class="wb-auth-header space-y-1">
                <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${effectiveRealmBrand}</h1>
                <p class="wb-auth-subtitle text-sm text-muted-foreground">${localizer.localize("waitlist.subtitle")}</p>
            </div>

            @if(errorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            @if(submitted)
                <div role="status" class="alert" data-variant="success">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("waitlist.status.title")}</h2>
                    <section>${localizer.localize("waitlist.status.submitted")}</section>
                </div>
            @endif

            <form method="post" action="/realms/${realmName}/waitlist" class="space-y-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

                <div class="space-y-2">
                    <label for="waitlist-email" class="label">${localizer.localize("admin.users.field.email")}</label>
                    <input id="waitlist-email"
                           name="email"
                           type="email"
                           value="${email}"
                           class="input w-full"
                           placeholder="${localizer.text("admin.users.field.emailPlaceholder")}"
                           required
                           maxlength="254"
                           autocomplete="email"
                           autofocus>
                </div>

                <div class="space-y-2">
                    <label for="waitlist-display-name" class="label">${localizer.localize("waitlist.field.displayName")}</label>
                    <input id="waitlist-display-name"
                           name="displayName"
                           type="text"
                           value="${displayName}"
                           class="input w-full"
                           placeholder="${localizer.text("waitlist.field.displayNamePlaceholder")}"
                           maxlength="255"
                           autocomplete="name">
                </div>

                <div class="space-y-2">
                    <label for="waitlist-note" class="label">${localizer.localize("waitlist.field.note")}</label>
                    <textarea id="waitlist-note"
                              name="note"
                              rows="3"
                              maxlength="1000"
                              class="textarea w-full"
                              placeholder="${localizer.text("waitlist.field.notePlaceholder")}">${note}</textarea>
                </div>

                @template.tag.botWidget(
                    localizer = localizer,
                    required = turnstileRequired,
                    provider = botProvider,
                    realmName = realmName,
                    siteKey = turnstileSiteKey,
                    action = turnstileAction,
                    altchaChallengeJson = altchaChallengeJson
                )

                <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("waitlist.action.submit")}
                </button>
            </form>

            <div class="border-t pt-4 text-center text-sm text-muted-foreground">
                <span>${localizer.localize("register.prompt.haveAccount")}</span>
                <a href="/realms/${realmName}/login"
                   class="wb-auth-link ms-1 font-medium text-foreground underline-offset-4 hover:underline">
                    ${localizer.localize("register.action.signIn")}
                </a>
            </div>
        </div>
    `
)
