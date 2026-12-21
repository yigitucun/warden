@import com.yigitucun.warden.branding.domain.RealmBranding
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String realmDisplayName
@param RealmBranding realmBranding = null
@param String principalName
@param String userCode = ""
@param boolean activated = false
@param boolean denied = false
@param boolean invalidCodeError = false
@param String formAction
@param String csrfParameterName
@param String csrfToken

@template.layout.auth(
    localizer = localizer,
    title = localizer.text("device.verification.pageTitle", realmBranding != null && realmBranding.displayName() != null ? realmBranding.displayName() : realmDisplayName),
    realmName = realmName,
    branding = realmBranding,
    maxWidthClass = "max-w-md",
    content = @`
        <div class="bg-card border rounded-lg p-6 space-y-6">
            @if(activated)
                <div class="space-y-2">
                    <div class="flex flex-wrap items-center justify-between gap-2">
                        <h1 class="text-lg font-semibold tracking-tight text-foreground min-w-0 truncate">
                            ${localizer.localize("device.verification.activated.title")}
                        </h1>
                        <span class="badge font-mono shrink-0" data-variant="secondary">${realmName}</span>
                    </div>
                    <p class="text-sm text-muted-foreground">
                        ${localizer.localize("device.verification.activated.description")}
                    </p>
                </div>

                <div role="status" class="alert">
                    @template.tag.icon(name = "check-circle")
                    <h2>${localizer.localize("device.verification.activated.title")}</h2>
                    <section>${localizer.localize("device.verification.accountLabel")} ${principalName}</section>
                </div>

                <div>
                    <a href="/realms/${realmName}/account" class="btn w-full" data-variant="outline" data-size="default">
                        ${localizer.localize("device.verification.activated.accountLink")}
                    </a>
                </div>
            @elseif(denied)
                <div class="space-y-2">
                    <div class="flex flex-wrap items-center justify-between gap-2">
                        <h1 class="text-lg font-semibold tracking-tight text-foreground min-w-0 truncate">
                            ${localizer.localize("device.verification.denied.title")}
                        </h1>
                        <span class="badge font-mono shrink-0" data-variant="secondary">${realmName}</span>
                    </div>
                    <p class="text-sm text-muted-foreground">
                        ${localizer.localize("device.verification.denied.description")}
                    </p>
                </div>

                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("device.verification.denied.title")}</h2>
                    <section>${localizer.localize("device.verification.denied.description")}</section>
                </div>

                <div>
                    <a href="${formAction}" class="btn w-full" data-variant="outline" data-size="default">
                        ${localizer.localize("device.verification.denied.retryLink")}
                    </a>
                </div>
            @else
                <div class="space-y-2">
                    <div class="flex flex-wrap items-center justify-between gap-2">
                        <h1 class="text-lg font-semibold tracking-tight text-foreground min-w-0 truncate">
                            ${localizer.localize("device.verification.title")}
                        </h1>
                        <span class="badge font-mono shrink-0" data-variant="secondary">${realmName}</span>
                    </div>
                    <p class="text-sm text-muted-foreground">
                        ${localizer.localize("device.verification.subtitle")}
                    </p>
                    <div class="text-xs text-muted-foreground pt-1">
                        <span>
                            ${localizer.localize("device.verification.accountLabel")}
                            <strong class="font-medium text-foreground">${principalName}</strong>
                        </span>
                    </div>
                </div>

                @if(invalidCodeError)
                    <div role="alert" class="alert" data-variant="destructive">
                        @template.tag.icon(name = "alert-circle")
                        <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                        <section>${localizer.localize("device.verification.error.invalidCode")}</section>
                    </div>
                @endif

                <form method="post" action="${formAction}" class="space-y-4">
                    <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">

                    <div class="space-y-2">
                        <label for="user-code" class="label">${localizer.localize("device.verification.codeLabel")}</label>
                        <input id="user-code"
                               name="user_code"
                               type="text"
                               value="${userCode}"
                               class="input w-full font-mono text-center tracking-widest uppercase"
                               placeholder="${localizer.text("device.verification.codePlaceholder")}"
                               aria-describedby="user-code-help"
                               autocomplete="off"
                               autofocus
                               required>
                        <p id="user-code-help" class="text-xs text-muted-foreground">
                            ${localizer.localize("device.verification.codeHelp")}
                        </p>
                    </div>

                    <div class="pt-1">
                        <button type="submit" class="btn w-full" data-variant="primary" data-size="default">
                            ${localizer.localize("device.verification.submit")}
                        </button>
                    </div>
                </form>
            @endif
        </div>
    `
)
