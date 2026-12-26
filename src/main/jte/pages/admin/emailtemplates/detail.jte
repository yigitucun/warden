@import java.util.Map
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.email.application.EmailTemplateService.RenderedTemplateResult
@import com.yigitucun.warden.email.domain.EmailTemplateKey
@import com.yigitucun.warden.email.domain.EmailTemplateVariable
@import com.yigitucun.warden.email.domain.RealmEmailTemplate
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param EmailTemplateKey templateKey
@param boolean smtpEnabled
@param boolean enabled
@param String fromAddress
@param String subject
@param String bodyHtml
@param String bodyText
@param String redirectUrl
@param String urlLifetimeSeconds
@param String errorMessage = null
@param String statusMessage = null
@param Map<String, String> fieldErrors = Map.of()
@param String testRecipient = ""
@param boolean openTestDialog = false
@param String testErrorMessage = null
@param RenderedTemplateResult preview

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text(templateKey.titleKey()),
    wideContent = true,
    content = @`
        <div class="space-y-6">
            <form id="email-template-form"
                  method="post"
                  action="/admin/realms/${realm.name()}/email-templates/${templateKey.name()}"
                  class="space-y-6">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                <div class="space-y-3">
                    <a href="/admin/realms/${realm.name()}/email-templates" class="btn -ms-2.5" data-variant="ghost">
                        @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.emailTemplates.action.backToList")}</span>
                    </a>

                    <div class="flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-between">
                        <div class="space-y-1 min-w-0">
                            <div class="flex flex-wrap items-center gap-2.5">
                                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize(templateKey.titleKey())}</h1>
                                @template.tag.statusBadge(
                                    variant = enabled ? "success" : "neutral",
                                    label = @`${enabled ? localizer.localize("common.enabled") : localizer.localize("common.disabled")}`,
                                    statusPillKey = "email-template-status",
                                    enabledLabel = localizer.text("common.enabled"),
                                    disabledLabel = localizer.text("common.disabled")
                                )
                            </div>
                            <p class="text-sm text-muted-foreground">
                                ${localizer.localize(templateKey.descriptionKey())}
                                <code class="ms-1 rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-foreground">${templateKey.primaryPlaceholder()}</code>
                            </p>
                        </div>

                        <div class="flex flex-wrap items-center gap-2.5 shrink-0">
                            <label for="email-template-enabled" class="inline-flex items-center gap-2 pe-2 cursor-pointer">
                                <span class="text-xs font-medium text-muted-foreground">${localizer.localize("common.enabled")}</span>
                                <input id="email-template-enabled"
                                       type="checkbox"
                                       role="switch"
                                       class="input shrink-0"
                                       name="enabled"
                                       value="true"
                                       checked="${enabled}"
                                       data-email-status-toggle="email-template-status"
                                       aria-label="${localizer.text("admin.emailTemplates.field.enabled")}">
                            </label>
                            <button type="button"
                                    class="btn"
                                    data-variant="outline"
                                    data-dialog-open="email-test-dialog">
                                @template.tag.icon(name = "send", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.emailTemplates.action.sendTest")}</span>
                            </button>
                            <button type="button"
                                    class="btn"
                                    data-variant="outline"
                                    data-dialog-open="email-reset-dialog">
                                @template.tag.icon(name = "rotate-ccw", dataIcon = "inline-start")
                                <span>${localizer.localize("admin.emailTemplates.action.reset")}</span>
                            </button>
                            <button type="submit" class="btn" data-variant="primary">
                                <span>${localizer.localize("common.save")}</span>
                            </button>
                        </div>
                    </div>
                </div>

                @if(statusMessage != null)
                    <div role="status" class="alert">
                        @template.tag.icon(name = "check-circle")
                        <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                        <section>${statusMessage}</section>
                    </div>
                @endif

                @if(errorMessage != null)
                    <div role="alert" class="alert" data-variant="destructive">
                        @template.tag.icon(name = "alert-circle")
                        <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                        <section>${errorMessage}</section>
                    </div>
                @endif

                @if(!smtpEnabled)
                    <div role="alert" class="alert">
                        @template.tag.icon(name = "alert-triangle")
                        <h2>${localizer.localize("admin.emailTemplates.smtpWarning.title")}</h2>
                        <section>
                            <p>
                                ${localizer.localize("admin.emailTemplates.smtpWarning.description")}
                                <a href="/admin/realms/${realm.name()}/email">${localizer.localize("admin.emailTemplates.smtpWarning.link")}</a>
                            </p>
                        </section>
                    </div>
                @endif

                <div class="grid gap-6 lg:grid-cols-12 items-start">
                    <div class="lg:col-span-4 space-y-6">
                        <section class="card">
                            <header>
                                <h2>${localizer.localize("admin.emailTemplates.section.config.title")}</h2>
                                <p>${localizer.localize("admin.emailTemplates.section.config.description")}</p>
                            </header>
                            <section class="space-y-4">
                                <div class="field gap-2">
                                    <label for="template-from" class="label">${localizer.localize("admin.emailTemplates.field.from")}</label>
                                    <input id="template-from"
                                           name="fromAddress"
                                           type="text"
                                           maxlength="${RealmEmailTemplate.MAX_FROM_LENGTH}"
                                           value="${fromAddress}"
                                           class="input w-full font-mono text-xs"
                                           placeholder="${localizer.text("admin.emailTemplates.field.fromPlaceholder")}"
                                           autocomplete="off">
                                    <p class="text-xs text-muted-foreground">${localizer.text("admin.emailTemplates.field.fromHelp")}</p>
                                </div>

                                <div class="field gap-2">
                                    <label for="template-subject" class="label">${localizer.localize("admin.emailTemplates.field.subject")}</label>
                                    <input id="template-subject"
                                           name="subject"
                                           type="text"
                                           maxlength="${RealmEmailTemplate.MAX_SUBJECT_LENGTH}"
                                           value="${subject}"
                                           class="input w-full"
                                           required
                                           autocomplete="off">
                                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.emailTemplates.field.subjectHelp")}</p>
                                </div>

                                @if(templateKey.supportsLinkSettings())
                                    <div class="border-t border-border pt-4 space-y-4">
                                        <div class="field gap-2">
                                            <label for="template-redirect-url" class="label">${localizer.localize("admin.emailTemplates.field.redirectUrl")}</label>
                                            <input id="template-redirect-url"
                                                   name="redirectUrl"
                                                   type="text"
                                                   maxlength="${RealmEmailTemplate.MAX_REDIRECT_URL_LENGTH}"
                                                   value="${redirectUrl}"
                                                   class="input w-full font-mono text-xs"
                                                   placeholder="${localizer.text("admin.emailTemplates.field.redirectUrlPlaceholder")}"
                                                   autocomplete="off">
                                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.emailTemplates.field.redirectUrlHelp")}</p>
                                        </div>

                                        <div class="field gap-2">
                                            <label for="template-url-lifetime" class="label">${localizer.localize("admin.emailTemplates.field.urlLifetime")}</label>
                                            <input id="template-url-lifetime"
                                                   name="urlLifetimeSeconds"
                                                   type="number"
                                                   min="${RealmEmailTemplate.MIN_URL_LIFETIME_SECONDS}"
                                                   max="${RealmEmailTemplate.MAX_URL_LIFETIME_SECONDS}"
                                                   value="${urlLifetimeSeconds}"
                                                   class="input w-full tabular-nums"
                                                   data-duration-seconds-input="template-url-lifetime-human"
                                                   aria-describedby="template-url-lifetime-human">
                                            @if(fieldErrors.containsKey("urlLifetimeSeconds"))
                                                <p role="alert" class="text-xs text-destructive">${fieldErrors.get("urlLifetimeSeconds")}</p>
                                            @else
                                                <p id="template-url-lifetime-human" class="text-xs text-muted-foreground tabular-nums">
                                                    ${localizer.localize("admin.emailTemplates.field.urlLifetimeHelp", RealmEmailTemplate.MIN_URL_LIFETIME_SECONDS, RealmEmailTemplate.MAX_URL_LIFETIME_SECONDS)}
                                                </p>
                                            @endif
                                        </div>
                                    </div>
                                @endif
                            </section>
                        </section>
                    </div>

                    <div class="lg:col-span-8 min-w-0">
                        <section class="card">
                            <header class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                                <div class="space-y-1">
                                    <h2>${localizer.localize("admin.emailTemplates.section.template.title")}</h2>
                                    <p>${localizer.localize("admin.emailTemplates.section.template.description")}</p>
                                </div>
                                <div class="flex flex-wrap items-center gap-2 shrink-0">
                                    <button type="button"
                                            class="btn"
                                            data-variant="outline"
                                            data-dialog-open="email-variables-dialog">
                                        @template.tag.icon(name = "braces", dataIcon = "inline-start")
                                        <span>${localizer.localize("admin.emailTemplates.action.showVariables")}</span>
                                    </button>
                                    <div class="tabs">
                                        <div role="tablist" aria-label="${localizer.text("admin.emailTemplates.tabs.label")}">
                                            <button type="button"
                                                    role="tab"
                                                    id="email-tab-editor"
                                                    aria-selected="true"
                                                    aria-controls="email-panel-editor"
                                                    data-email-tab="editor">
                                                ${localizer.localize("admin.emailTemplates.tab.editor")}
                                            </button>
                                            <button type="button"
                                                    role="tab"
                                                    id="email-tab-preview"
                                                    aria-selected="false"
                                                    aria-controls="email-panel-preview"
                                                    data-email-tab="preview"
                                                    hx-post="/admin/realms/${realm.name()}/email-templates/${templateKey.name()}/preview"
                                                    hx-include="#email-template-form"
                                                    hx-target="#email-preview-container"
                                                    hx-swap="innerHTML"
                                                    data-no-spinner="true">
                                                ${localizer.localize("admin.emailTemplates.tab.preview")}
                                            </button>
                                        </div>
                                    </div>
                                </div>
                            </header>

                            <section class="space-y-4">
                                <div id="email-panel-editor" role="tabpanel" aria-labelledby="email-tab-editor" class="space-y-3">
                                    <div class="flex items-center justify-between gap-2">
                                        <div class="inline-flex items-center rounded-lg border border-border bg-muted/40 p-0.5 gap-0.5"
                                             role="group"
                                             aria-label="${localizer.text("admin.emailTemplates.editor.modeLabel")}">
                                            <button type="button"
                                                    class="segmented-pill"
                                                    data-active="true"
                                                    data-email-body-mode="html">
                                                @template.tag.icon(name = "code", className = "size-3.5 shrink-0")
                                                <span>${localizer.localize("admin.emailTemplates.editor.html")}</span>
                                            </button>
                                            <button type="button"
                                                    class="segmented-pill"
                                                    data-active="false"
                                                    data-email-body-mode="text">
                                                @template.tag.icon(name = "file-text", className = "size-3.5 shrink-0")
                                                <span>${localizer.localize("admin.emailTemplates.editor.plainText")}</span>
                                            </button>
                                        </div>
                                        <span class="text-xs text-muted-foreground">${localizer.localize("admin.emailTemplates.editor.safeHint")}</span>
                                    </div>

                                    <div data-email-body-panel="html" class="email-code-editor">
                                        <pre class="email-code-gutter" data-editor-gutter="template-body-html" aria-hidden="true">1</pre>
                                        <textarea id="template-body-html"
                                                  name="bodyHtml"
                                                  rows="24"
                                                  spellcheck="false"
                                                  required
                                                  data-line-numbered-editor="template-body-html"
                                                  aria-label="${localizer.text("admin.emailTemplates.editor.htmlLabel")}"
                                                  class="email-code-textarea">${bodyHtml}</textarea>
                                    </div>

                                    <div data-email-body-panel="text" class="hidden space-y-2">
                                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.emailTemplates.editor.plainTextHelp")}</p>
                                        <textarea id="template-body-text"
                                                  name="bodyText"
                                                  rows="18"
                                                  spellcheck="false"
                                                  aria-label="${localizer.text("admin.emailTemplates.editor.plainTextLabel")}"
                                                  class="textarea w-full font-mono text-xs leading-relaxed">${bodyText}</textarea>
                                    </div>
                                </div>

                                <div id="email-panel-preview" role="tabpanel" aria-labelledby="email-tab-preview" class="hidden">
                                    <div id="email-preview-container">
                                        @template.pages.admin.emailtemplates.preview(
                                            localizer = localizer,
                                            preview = preview,
                                            templateKey = templateKey
                                        )
                                    </div>
                                </div>
                            </section>
                        </section>
                    </div>
                </div>
            </form>
        </div>

        <dialog id="email-variables-dialog"
                class="dialog"
                aria-labelledby="email-variables-dialog-title">
            <div class="sm:max-w-xl">
                <header>
                    <h2 id="email-variables-dialog-title">${localizer.localize("admin.emailTemplates.variables.title")}</h2>
                    <p>${localizer.localize("admin.emailTemplates.variables.description")}</p>
                </header>
                <section class="overflow-y-auto max-h-[55vh] space-y-4">
                    <div>
                        <label for="email-var-search" class="sr-only">${localizer.localize("admin.emailTemplates.variables.searchPlaceholder")}</label>
                        <div class="input-group">
                            <span data-align="inline-start" aria-hidden="true">
                                @template.tag.icon(name = "search", className = "size-4 shrink-0")
                            </span>
                            <input id="email-var-search"
                                   type="search"
                                   placeholder="${localizer.text("admin.emailTemplates.variables.searchPlaceholder")}"
                                   data-var-search-input="email-variables-list"
                                   autocomplete="off">
                        </div>
                    </div>
                    <div id="email-variables-list" class="space-y-4">
                        <div class="space-y-2" data-var-group>
                            <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.emailTemplates.variables.group.template")}
                            </h3>
                            <ul class="divide-y divide-border rounded-lg border border-border overflow-hidden">
                                @for(EmailTemplateVariable variable : templateKey.templateSpecificVariables())
                                    !{String token = "{{ " + variable.name() + " }}";}
                                    <li class="flex items-center justify-between gap-3 px-3 py-2.5 bg-background"
                                        data-var-item
                                        data-var-search="${variable.name()} ${localizer.text(variable.descriptionKey())}">
                                        <div class="min-w-0 space-y-0.5">
                                            <code class="font-mono text-xs font-medium text-foreground">${token}</code>
                                            <p class="text-xs text-muted-foreground">${localizer.localize(variable.descriptionKey())}</p>
                                        </div>
                                        <button type="button"
                                                class="btn shrink-0"
                                                data-variant="outline"
                                                data-size="xs"
                                                data-copy-value="${token}"
                                                data-copied-label="${localizer.text("common.copied")}">
                                            @template.tag.icon(name = "copy", className = "size-3.5 shrink-0", dataIcon = "inline-start")
                                            <span>${localizer.localize("common.copy")}</span>
                                        </button>
                                    </li>
                                @endfor
                            </ul>
                        </div>

                        <div class="space-y-2" data-var-group>
                            <h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                                ${localizer.localize("admin.emailTemplates.variables.group.common")}
                            </h3>
                            <ul class="divide-y divide-border rounded-lg border border-border overflow-hidden">
                                @for(EmailTemplateVariable variable : EmailTemplateKey.COMMON_VARIABLES)
                                    !{String token = "{{ " + variable.name() + " }}";}
                                    <li class="flex items-center justify-between gap-3 px-3 py-2.5 bg-background"
                                        data-var-item
                                        data-var-search="${variable.name()} ${localizer.text(variable.descriptionKey())}">
                                        <div class="min-w-0 space-y-0.5">
                                            <code class="font-mono text-xs font-medium text-foreground">${token}</code>
                                            <p class="text-xs text-muted-foreground">${localizer.localize(variable.descriptionKey())}</p>
                                        </div>
                                        <button type="button"
                                                class="btn shrink-0"
                                                data-variant="outline"
                                                data-size="xs"
                                                data-copy-value="${token}"
                                                data-copied-label="${localizer.text("common.copied")}">
                                            @template.tag.icon(name = "copy", className = "size-3.5 shrink-0", dataIcon = "inline-start")
                                            <span>${localizer.localize("common.copy")}</span>
                                        </button>
                                    </li>
                                @endfor
                            </ul>
                        </div>

                        <p class="hidden text-center text-sm text-muted-foreground py-4" data-var-empty>
                            ${localizer.localize("admin.emailTemplates.variables.empty")}
                        </p>
                    </div>
                </section>
                <footer>
                    <button type="button" class="btn" data-variant="outline" data-dialog-close="email-variables-dialog">
                        ${localizer.localize("common.close")}
                    </button>
                </footer>
                <button type="button"
                        class="btn"
                        data-variant="ghost"
                        data-size="icon-sm"
                        data-dialog-close="email-variables-dialog"
                        aria-label="${localizer.text("common.close")}">
                    @template.tag.icon(name = "close")
                </button>
            </div>
        </dialog>

        <dialog id="email-test-dialog"
                class="dialog"
                aria-labelledby="email-test-dialog-title"
                data-auto-open-dialog="${openTestDialog ? "true" : null}"
                data-reset-on-close="true">
            <div class="sm:max-w-md">
                <header>
                    <h2 id="email-test-dialog-title">${localizer.localize("admin.emailTemplates.testDialog.title")}</h2>
                    <p>${localizer.localize("admin.emailTemplates.testDialog.description")}</p>
                </header>
                <section>
                    <form id="email-test-form"
                          method="post"
                          action="/admin/realms/${realm.name()}/email-templates/${templateKey.name()}/test"
                          class="space-y-4">
                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                        @if(testErrorMessage != null)
                            <div role="alert" class="alert" data-variant="destructive" data-dialog-error="true">
                                @template.tag.icon(name = "alert-circle")
                                <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                                <section>${testErrorMessage}</section>
                            </div>
                        @endif

                        <div class="field gap-2">
                            <label for="template-test-recipient" class="label">${localizer.localize("admin.email.field.testRecipient")}</label>
                            <input id="template-test-recipient"
                                   name="recipient"
                                   type="email"
                                   value="${testRecipient}"
                                   class="input w-full"
                                   placeholder="${localizer.text("admin.email.field.testRecipientPlaceholder")}"
                                   required
                                   autocomplete="off">
                        </div>
                    </form>
                </section>
                <footer>
                    <button type="button" class="btn" data-variant="outline" data-dialog-close="email-test-dialog">
                        ${localizer.localize("common.cancel")}
                    </button>
                    <button type="submit" form="email-test-form" class="btn" data-variant="primary">
                        @template.tag.icon(name = "send", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.emailTemplates.action.sendTest")}</span>
                    </button>
                </footer>
                <button type="button"
                        class="btn"
                        data-variant="ghost"
                        data-size="icon-sm"
                        data-dialog-close="email-test-dialog"
                        aria-label="${localizer.text("common.close")}">
                    @template.tag.icon(name = "close")
                </button>
            </div>
        </dialog>

        <dialog id="email-reset-dialog"
                class="alert-dialog"
                role="alertdialog"
                aria-labelledby="email-reset-dialog-title"
                aria-describedby="email-reset-dialog-description">
            <div class="sm:max-w-md">
                <header>
                    <figure>@template.tag.icon(name = "alert-triangle", className = "size-5 shrink-0 text-destructive")</figure>
                    <h2 id="email-reset-dialog-title">${localizer.localize("admin.emailTemplates.resetDialog.title")}</h2>
                    <p id="email-reset-dialog-description">${localizer.localize("admin.emailTemplates.resetDialog.description")}</p>
                </header>
                <form id="email-reset-form"
                      method="post"
                      action="/admin/realms/${realm.name()}/email-templates/${templateKey.name()}/reset"
                      class="hidden">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                </form>
                <footer>
                    <button type="button" class="btn" data-variant="outline" data-dialog-close="email-reset-dialog">
                        ${localizer.localize("common.cancel")}
                    </button>
                    <button type="submit" form="email-reset-form" class="btn" data-variant="destructive">
                        ${localizer.localize("admin.emailTemplates.action.resetConfirm")}
                    </button>
                </footer>
            </div>
        </dialog>
    `
)
