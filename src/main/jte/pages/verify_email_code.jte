@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String email = ""
@param int codeLength = 6
@param int codeLifetimeMinutes = 15
@param boolean registered = false
@param boolean verified = false
@param boolean hasError = false
@param String csrfParameterName = "_csrf"
@param String csrfToken = ""

!{
    String effectiveRealmBrand = localizer.effectiveBrandName(realmBranding, realmDisplayName);
}

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("verifyEmail.code.pageTitle", effectiveRealmBrand),
    realmName = realmName,
    realmDisplayName = realmDisplayName,
    branding = realmBranding,
    content = @`
        <div class="wb-auth-card bg-card border rounded-lg p-6 space-y-6">
            <div class="wb-auth-header space-y-1">
                <h1 class="wb-auth-title text-lg font-semibold tracking-tight text-foreground truncate">${effectiveRealmBrand}</h1>
                @if(!verified)
                    <p class="wb-auth-subtitle text-sm text-muted-foreground">${localizer.localize("verifyEmail.code.subtitle", codeLength)}</p>
                @endif
            </div>

            @if(verified)
                <div role="status" class="alert" data-variant="success">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("verifyEmail.success.title")}</h2>
                    <section>${localizer.localize("verifyEmail.success.description")}</section>
                </div>

                <a href="/realms/${realmName}/login" class="btn w-full" data-variant="primary" data-size="default">
                    ${localizer.localize("verifyEmail.action.continueToLogin")}
                </a>
            @else
                @if(registered)
                    <div role="status" class="alert" data-variant="success">
                        @template.tag.icon(name = "check-circle")
                        <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                        <section>${localizer.localize("verifyEmail.code.status.sent", codeLifetimeMinutes)}</section>
                    </div>
                @endif

                @if(hasError)
                    <div role="alert" class="alert" data-variant="destructive">
                        @template.tag.icon(name = "alert-circle")
                        <h2>${localizer.localize("verifyEmail.error.title")}</h2>
                        <section>${localizer.localize("verifyEmail.code.error.invalid")}</section>
                    </div>
                @endif

                <form method="post" action="/realms/${realmName}/verify-email/code" class="space-y-4">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

                    <div class="space-y-2">
                        <label for="verify-code-email" class="label">${localizer.localize("admin.users.field.email")}</label>
                        <input id="verify-code-email"
                               name="email"
                               type="email"
                               class="input w-full"
                               value="${email}"
                               placeholder="${localizer.text("admin.users.field.emailPlaceholder")}"
                               required
                               maxlength="254"
                               autocomplete="email">
                    </div>

                    <div class="space-y-2">
                        <label for="verify-email-code" class="label">${localizer.localize("verifyEmail.code.field.code")}</label>
                        <input id="verify-email-code"
                               name="code"
                               type="text"
                               inputmode="numeric"
                               pattern="[0-9]{${codeLength}}"
                               minlength="${codeLength}"
                               maxlength="${codeLength}"
                               autocomplete="one-time-code"
                               required
                               autofocus
                               placeholder="${"0".repeat(codeLength)}"
                               aria-invalid="${hasError ? "true" : null}"
                               class="input w-full text-center font-mono text-lg tracking-[0.35em] tabular-nums">
                        <p class="text-xs text-muted-foreground text-center tabular-nums">
                            ${localizer.localize("verifyEmail.code.field.codeHelp", codeLength, codeLifetimeMinutes)}
                        </p>
                    </div>

                    <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                        ${localizer.localize("verifyEmail.action.confirm")}
                    </button>
                </form>

                <div class="border-t pt-4 flex items-center justify-between gap-2 text-xs text-muted-foreground">
                    <a href="/realms/${realmName}/resend-verification" class="wb-auth-link hover:text-foreground underline underline-offset-4">
                        ${localizer.localize("verifyEmail.code.action.resend")}
                    </a>
                    <a href="/realms/${realmName}/login" class="wb-auth-link font-medium text-foreground underline underline-offset-4">
                        ${localizer.localize("verifyEmail.action.continueToLogin")}
                    </a>
                </div>
            @endif
        </div>
    `
)
