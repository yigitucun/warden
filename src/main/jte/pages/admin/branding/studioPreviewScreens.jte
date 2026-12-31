@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String brandDisplayName

<%-- 1. Login --%>
<div data-studio-screen="login" class="space-y-5">
    <div class="wb-auth-header space-y-1">
        <h2 class="wb-auth-title truncate">${localizer.localize("admin.branding.studio.preview.login.title", brandDisplayName)}</h2>
        <p class="wb-auth-subtitle">${localizer.localize("admin.branding.studio.preview.login.subtitle")}</p>
    </div>

    <div class="wb-auth-methods">
        <div class="wb-auth-primary-method space-y-4">
            <div class="space-y-1.5">
                <label for="studio-preview-login-user" class="label">${localizer.localize("login.field.username")}</label>
                <input id="studio-preview-login-user"
                       type="text"
                       class="input w-full"
                       value="alice@acme.test"
                       tabindex="-1"
                       aria-hidden="true">
            </div>
            <div class="space-y-1.5">
                <div class="flex items-center justify-between gap-2">
                    <label for="studio-preview-login-pass" class="label">${localizer.localize("login.field.password")}</label>
                    <a href="#preview-forgot" data-studio-preview-noop class="wb-auth-link" tabindex="-1">
                        ${localizer.localize("login.action.forgotPassword")}
                    </a>
                </div>
                <input id="studio-preview-login-pass"
                       type="password"
                       class="input w-full"
                       value="••••••••••••"
                       tabindex="-1"
                       aria-hidden="true">
            </div>
            <button type="button" data-studio-preview-noop class="btn w-full" data-variant="primary" data-size="default" tabindex="-1">
                ${localizer.localize("admin.branding.studio.preview.login.continue")}
            </button>
        </div>

        <div class="wb-auth-separator wb-auth-divider" aria-hidden="true">
            <span>${localizer.localize("admin.branding.studio.preview.login.or")}</span>
        </div>

        <div class="wb-auth-social-methods space-y-2">
            <button type="button" data-studio-preview-noop class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default" tabindex="-1">
                @template.tag.icon(name = "google", dataIcon = "inline-start")
                <span>${localizer.localize("login.action.continueWith", "Google")}</span>
            </button>
            <button type="button" data-studio-preview-noop class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default" tabindex="-1">
                @template.tag.icon(name = "github", dataIcon = "inline-start")
                <span>${localizer.localize("login.action.continueWith", "GitHub")}</span>
            </button>
            <button type="button" data-studio-preview-noop class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default" tabindex="-1">
                @template.tag.icon(name = "building-2", dataIcon = "inline-start")
                <span>${localizer.localize("admin.branding.studio.preview.login.sso")}</span>
            </button>
        </div>
    </div>

    <div class="wb-studio-card-footer text-center">
        <span>${localizer.localize("login.prompt.noAccount")}</span>
        <a href="#preview-signup" data-studio-preview-noop class="wb-auth-link ms-1" tabindex="-1">
            ${localizer.localize("login.action.createAccount")}
        </a>
    </div>
</div>

<%-- 2. Sign Up --%>
<div data-studio-screen="signup" class="space-y-5" hidden>
    <div class="wb-auth-header space-y-1">
        <h2 class="wb-auth-title truncate">${localizer.localize("admin.branding.studio.preview.signup.title")}</h2>
        <p class="wb-auth-subtitle">${localizer.localize("admin.branding.studio.preview.signup.subtitle", brandDisplayName)}</p>
    </div>

    <div class="space-y-4">
        <div class="space-y-1.5">
            <label for="studio-preview-signup-name" class="label">${localizer.localize("admin.branding.studio.preview.signup.nameLabel")}</label>
            <input id="studio-preview-signup-name"
                   type="text"
                   class="input w-full"
                   value="Alice Rivera"
                   tabindex="-1"
                   aria-hidden="true">
        </div>
        <div class="space-y-1.5">
            <label for="studio-preview-signup-email" class="label">${localizer.localize("admin.users.field.email")}</label>
            <input id="studio-preview-signup-email"
                   type="email"
                   class="input w-full"
                   value="alice@acme.test"
                   tabindex="-1"
                   aria-hidden="true">
        </div>
        <div class="space-y-1.5">
            <label for="studio-preview-signup-pass" class="label">${localizer.localize("login.field.password")}</label>
            <input id="studio-preview-signup-pass"
                   type="password"
                   class="input w-full"
                   value="••••••••••••"
                   tabindex="-1"
                   aria-hidden="true">
        </div>
        <button type="button" data-studio-preview-noop class="btn w-full" data-variant="primary" data-size="default" tabindex="-1">
            ${localizer.localize("register.action.submit")}
        </button>
    </div>

    <div class="wb-studio-card-footer text-center">
        <span>${localizer.localize("register.prompt.haveAccount")}</span>
        <a href="#preview-login" data-studio-preview-noop class="wb-auth-link ms-1" tabindex="-1">
            ${localizer.localize("admin.branding.studio.preview.backToSignIn")}
        </a>
    </div>
</div>

<%-- 3. MFA Verification --%>
<div data-studio-screen="mfa" class="space-y-5" hidden>
    <div class="wb-auth-header space-y-1">
        <h2 class="wb-auth-title truncate">${localizer.localize("admin.branding.studio.preview.mfa.title")}</h2>
        <p class="wb-auth-subtitle">${localizer.localize("admin.branding.studio.preview.mfa.subtitle")}</p>
    </div>

    <div class="space-y-4">
        <div class="space-y-1.5">
            <label for="studio-preview-mfa-account" class="label">${localizer.localize("admin.branding.studio.preview.accountLabel")}</label>
            <input id="studio-preview-mfa-account"
                   type="text"
                   class="input w-full"
                   value="alice@acme.test"
                   readonly
                   tabindex="-1"
                   aria-hidden="true">
        </div>
        <div class="space-y-1.5">
            <label for="studio-preview-mfa-code" class="label">${localizer.localize("admin.branding.studio.preview.mfa.codeLabel")}</label>
            <input id="studio-preview-mfa-code"
                   type="text"
                   class="input w-full font-mono text-center tracking-[0.35em] tabular-nums"
                   value="482916"
                   tabindex="-1"
                   aria-hidden="true">
        </div>
        <label class="flex items-center gap-2.5 text-xs wb-auth-body">
            <input type="checkbox" class="input shrink-0" checked tabindex="-1" aria-hidden="true">
            <span>${localizer.localize("admin.branding.studio.preview.mfa.rememberDevice")}</span>
        </label>
        <button type="button" data-studio-preview-noop class="btn w-full" data-variant="primary" data-size="default" tabindex="-1">
            ${localizer.localize("admin.branding.studio.preview.mfa.verify")}
        </button>
    </div>

    <div class="wb-studio-card-footer text-center">
        <a href="#preview-recovery" data-studio-preview-noop class="wb-auth-link" tabindex="-1">
            ${localizer.localize("admin.branding.studio.preview.mfa.recoveryLink")}
        </a>
    </div>
</div>

<%-- 4. Passkey --%>
<div data-studio-screen="passkey" class="space-y-5" hidden>
    <div class="wb-auth-header space-y-1">
        <h2 class="wb-auth-title truncate">${localizer.localize("admin.branding.studio.preview.passkey.title")}</h2>
        <p class="wb-auth-subtitle">${localizer.localize("admin.branding.studio.preview.passkey.subtitle")}</p>
    </div>

    <div class="flex flex-col items-center py-3">
        <div class="wb-studio-icon-ring flex size-14 items-center justify-center rounded-full">
            @template.tag.icon(name = "fingerprint", className = "size-7 shrink-0")
        </div>
    </div>

    <div class="space-y-2.5">
        <button type="button" data-studio-preview-noop class="btn w-full" data-variant="primary" data-size="default" tabindex="-1">
            @template.tag.icon(name = "keys", dataIcon = "inline-start")
            <span>${localizer.localize("admin.branding.studio.preview.passkey.primaryButton")}</span>
        </button>
        <button type="button" data-studio-preview-noop class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default" tabindex="-1">
            ${localizer.localize("admin.branding.studio.preview.passkey.fallbackButton")}
        </button>
    </div>
</div>

<%-- 5. Passwordless Email --%>
<div data-studio-screen="passwordless" class="space-y-5" hidden>
    <div class="wb-auth-header space-y-1">
        <h2 class="wb-auth-title truncate">${localizer.localize("admin.branding.studio.preview.passwordless.title")}</h2>
        <p class="wb-auth-subtitle">${localizer.localize("admin.branding.studio.preview.passwordless.subtitle")}</p>
    </div>

    <div class="space-y-4">
        <div class="space-y-1.5">
            <label for="studio-preview-passwordless-email" class="label">${localizer.localize("admin.users.field.email")}</label>
            <input id="studio-preview-passwordless-email"
                   type="email"
                   class="input w-full"
                   value="alice@acme.test"
                   tabindex="-1"
                   aria-hidden="true">
        </div>
        <button type="button" data-studio-preview-noop class="btn w-full" data-variant="primary" data-size="default" tabindex="-1">
            ${localizer.localize("admin.branding.studio.preview.passwordless.sendCode")}
        </button>
    </div>

    <div class="wb-studio-card-footer text-center">
        <a href="#preview-login" data-studio-preview-noop class="wb-auth-link" tabindex="-1">
            ${localizer.localize("admin.branding.studio.preview.backToSignIn")}
        </a>
    </div>
</div>

<%-- 6. Forgot Password --%>
<div data-studio-screen="forgot-password" class="space-y-5" hidden>
    <div class="wb-auth-header space-y-1">
        <h2 class="wb-auth-title truncate">${localizer.localize("admin.branding.studio.preview.forgot.title")}</h2>
        <p class="wb-auth-subtitle">${localizer.localize("admin.branding.studio.preview.forgot.subtitle")}</p>
    </div>

    <div class="space-y-4">
        <div class="space-y-1.5">
            <label for="studio-preview-forgot-email" class="label">${localizer.localize("admin.users.field.email")}</label>
            <input id="studio-preview-forgot-email"
                   type="email"
                   class="input w-full"
                   value="alice@acme.test"
                   tabindex="-1"
                   aria-hidden="true">
        </div>
        <button type="button" data-studio-preview-noop class="btn w-full" data-variant="primary" data-size="default" tabindex="-1">
            ${localizer.localize("admin.branding.studio.preview.forgot.sendLink")}
        </button>
    </div>

    <div class="wb-studio-card-footer text-center">
        <a href="#preview-login" data-studio-preview-noop class="wb-auth-link" tabindex="-1">
            ${localizer.localize("admin.branding.studio.preview.backToSignIn")}
        </a>
    </div>
</div>

<%-- 7. OAuth2 Consent --%>
<div data-studio-screen="consent" class="space-y-5" hidden>
    <div class="wb-auth-header space-y-1">
        <h2 class="wb-auth-title truncate">${localizer.localize("admin.branding.studio.preview.consent.title")}</h2>
        <p class="wb-auth-subtitle">${localizer.localize("admin.branding.studio.preview.consent.subtitle")}</p>
    </div>

    <div class="space-y-2.5">
        <label class="wb-studio-scope-row flex items-start gap-2.5 p-2.5">
            <input type="checkbox" class="input shrink-0 mt-0.5" checked tabindex="-1" aria-hidden="true">
            <span class="min-w-0 space-y-0.5">
                <span class="block text-xs font-medium wb-studio-heading-copy font-mono">openid</span>
                <span class="block text-xs wb-auth-body">${localizer.localize("admin.branding.studio.preview.consent.scopeOpenid")}</span>
            </span>
        </label>
        <label class="wb-studio-scope-row flex items-start gap-2.5 p-2.5">
            <input type="checkbox" class="input shrink-0 mt-0.5" checked tabindex="-1" aria-hidden="true">
            <span class="min-w-0 space-y-0.5">
                <span class="block text-xs font-medium wb-studio-heading-copy font-mono">profile</span>
                <span class="block text-xs wb-auth-body">${localizer.localize("admin.branding.studio.preview.consent.scopeProfile")}</span>
            </span>
        </label>
        <label class="wb-studio-scope-row flex items-start gap-2.5 p-2.5">
            <input type="checkbox" class="input shrink-0 mt-0.5" checked tabindex="-1" aria-hidden="true">
            <span class="min-w-0 space-y-0.5">
                <span class="block text-xs font-medium wb-studio-heading-copy font-mono">email</span>
                <span class="block text-xs wb-auth-body">${localizer.localize("admin.branding.studio.preview.consent.scopeEmail")}</span>
            </span>
        </label>
    </div>

    <div class="grid grid-cols-2 gap-2.5">
        <button type="button" data-studio-preview-noop class="btn wb-auth-secondary-btn w-full" data-variant="outline" data-size="default" tabindex="-1">
            ${localizer.localize("common.cancel")}
        </button>
        <button type="button" data-studio-preview-noop class="btn w-full" data-variant="primary" data-size="default" tabindex="-1">
            ${localizer.localize("admin.branding.preview.allow")}
        </button>
    </div>
</div>

<%-- 8. Device Code --%>
<div data-studio-screen="device-code" class="space-y-5" hidden>
    <div class="wb-auth-header space-y-1">
        <h2 class="wb-auth-title truncate">${localizer.localize("admin.branding.studio.preview.device.title")}</h2>
        <p class="wb-auth-subtitle">${localizer.localize("admin.branding.studio.preview.device.subtitle")}</p>
    </div>

    <div class="space-y-4">
        <div class="space-y-1.5">
            <label for="studio-preview-device-code" class="label">${localizer.localize("admin.branding.preview.deviceCodeLabel")}</label>
            <input id="studio-preview-device-code"
                   type="text"
                   class="input w-full font-mono text-center tracking-widest uppercase tabular-nums"
                   value="ABCD-EFGH"
                   tabindex="-1"
                   aria-hidden="true">
        </div>
        <button type="button" data-studio-preview-noop class="btn w-full" data-variant="primary" data-size="default" tabindex="-1">
            ${localizer.localize("admin.branding.preview.continue")}
        </button>
    </div>
</div>
