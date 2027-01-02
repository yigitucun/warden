@import java.util.List
@import java.util.Map
@import java.util.UUID
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.admin.web.AdminWebhookController
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer
@import com.yigitucun.warden.webhook.domain.RealmWebhook
@import com.yigitucun.warden.webhook.domain.WebhookDelivery
@import com.yigitucun.warden.webhook.domain.WebhookEventCatalog

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<RealmWebhook> webhooks
@param List<WebhookDelivery> deliveries
@param Map<UUID, String> webhookNames
@param RealmWebhook editingWebhook = null
@param List<WebhookEventCatalog.EventCategory> eventCategories
@param String generatedWebhookSecret = null
@param String webhookStatusMessage = null
@param String webhookErrorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.webhooks.title"),
    includeDropdownMenu = true,
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.webhooks.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.webhooks.description", realm.name())}</p>
                </div>
            </div>

            @if(generatedWebhookSecret != null)
                <div id="one-time-webhook-secret" role="alert" class="rounded-xl border bg-muted/60 p-4 space-y-3">
                    <div class="flex items-start gap-2.5">
                        @template.tag.icon(name = "alert-triangle", className = "size-4 shrink-0 mt-0.5 text-foreground")
                        <div class="space-y-1 min-w-0">
                            <p class="text-sm font-medium text-foreground">${localizer.localize("admin.webhooks.secret.oneTimeTitle")}</p>
                            <p class="text-xs text-foreground/80">${localizer.text("admin.webhooks.secret.oneTimeWarning")}</p>
                        </div>
                    </div>
                    <div class="flex items-center justify-between gap-2 rounded-md border bg-background px-3 py-2 min-w-0">
                        <code class="font-mono text-xs text-foreground break-all select-all">${generatedWebhookSecret}</code>
                        <button type="button"
                                class="btn shrink-0"
                                data-variant="outline"
                                data-copy-value="${generatedWebhookSecret}"
                                data-copied-label="${localizer.text("common.copied")}"
                                aria-label="${localizer.text("common.copy")}"
                                title="${localizer.text("common.copy")}">
                            @template.tag.icon(name = "copy", dataIcon = "inline-start")
                            <span>${localizer.localize("common.copy")}</span>
                        </button>
                    </div>
                </div>
            @endif

            @if(webhookErrorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${webhookErrorMessage}</section>
                </div>
            @endif


            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="flex items-center justify-between gap-2">
                    <div class="space-y-1">
                        <h2 class="text-base font-semibold tracking-tight text-foreground">
                            @if(editingWebhook != null)
                                ${localizer.localize("admin.webhooks.form.editTitle", editingWebhook.name())}
                            @else
                                ${localizer.localize("admin.webhooks.form.createTitle")}
                            @endif
                        </h2>
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.webhooks.form.description")}</p>
                    </div>
                    @if(editingWebhook != null)
                        <a href="/admin/realms/${realm.name()}/webhooks" class="btn" data-variant="ghost">
                            ${localizer.localize("common.cancel")}
                        </a>
                    @endif
                </div>

                <form method="post"
                      action="${editingWebhook != null ? "/admin/realms/" + realm.name() + "/webhooks/" + editingWebhook.id() : "/admin/realms/" + realm.name() + "/webhooks"}"
                      class="space-y-4">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                    <div class="grid gap-4 sm:grid-cols-2">
                        <div class="space-y-2">
                            <label for="webhook-name" class="text-sm font-medium text-foreground">
                                ${localizer.localize("admin.webhooks.field.name")}
                            </label>
                            <input id="webhook-name"
                                   name="name"
                                   type="text"
                                   required
                                   maxlength="128"
                                   value="${editingWebhook != null ? editingWebhook.name() : ""}"
                                   placeholder="${localizer.text("admin.webhooks.field.namePlaceholder")}"
                                   class="input w-full">
                        </div>

                        <div class="space-y-2">
                            <label for="webhook-target-url" class="text-sm font-medium text-foreground">
                                ${localizer.localize("admin.webhooks.field.targetUrl")}
                            </label>
                            <input id="webhook-target-url"
                                   name="targetUrl"
                                   type="url"
                                   required
                                   value="${editingWebhook != null ? editingWebhook.targetUrl() : ""}"
                                   placeholder="https://example.com/webhooks/warden"
                                   class="input w-full font-mono text-xs">
                        </div>
                    </div>

                    <div class="flex items-center gap-2">
                        <input id="webhook-enabled"
                               name="enabled"
                               type="checkbox"
                               value="true"
                               checked="${editingWebhook == null || editingWebhook.enabled()}"
                               class="checkbox">
                        <label for="webhook-enabled" class="text-sm text-foreground">
                            ${localizer.localize("admin.webhooks.field.enabled")}
                        </label>
                    </div>

                    <fieldset class="space-y-2">
                        <legend class="text-sm font-medium text-foreground">${localizer.localize("admin.webhooks.field.events")}</legend>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.webhooks.field.eventsHelp")}</p>
                        <div class="space-y-4 rounded-lg border bg-muted/30 p-3 max-h-80 overflow-y-auto">
                            <label class="flex items-center gap-2 text-xs font-medium text-foreground pb-2 border-b border-border">
                                <input type="checkbox"
                                       name="eventTypes"
                                       value="${WebhookEventCatalog.WILDCARD}"
                                       checked="${editingWebhook != null && editingWebhook.eventTypes().contains(WebhookEventCatalog.WILDCARD)}"
                                       class="checkbox shrink-0">
                                <span class="font-mono">*</span>
                                <span class="text-muted-foreground">${localizer.localize("admin.webhooks.field.allEvents")}</span>
                            </label>
                            @for(WebhookEventCatalog.EventCategory category : eventCategories)
                                <div class="space-y-2">
                                    <p class="text-xs font-semibold text-foreground">${localizer.localize("admin.webhooks.category." + category.key())}</p>
                                    <div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                                        @for(String eventType : category.eventTypes())
                                            <label class="flex items-center gap-2 text-xs text-foreground min-w-0">
                                                <input type="checkbox"
                                                       name="eventTypes"
                                                       value="${eventType}"
                                                       checked="${editingWebhook != null && editingWebhook.eventTypes().contains(eventType)}"
                                                       class="checkbox shrink-0">
                                                <span class="font-mono truncate" title="${eventType}">${eventType}</span>
                                            </label>
                                        @endfor
                                    </div>
                                </div>
                            @endfor
                        </div>
                    </fieldset>

                    <div class="flex items-center justify-end gap-2">
                        <button type="submit" class="btn" data-variant="primary">
                            @if(editingWebhook != null)
                                ${localizer.localize("admin.webhooks.action.save")}
                            @else
                                ${localizer.localize("admin.webhooks.action.create")}
                            @endif
                        </button>
                    </div>
                </form>
            </section>

            <section class="rounded-xl border bg-card overflow-hidden">
                <div class="border-b px-5 py-4">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.webhooks.list.title")}</h2>
                </div>

                @if(webhooks.isEmpty())
                    <div class="p-6">
                        @template.components.empty_state(
                            iconName = "webhook",
                            title = localizer.text("admin.webhooks.empty.title"),
                            description = localizer.text("admin.webhooks.empty.description"),
                            bordered = false
                        )
                    </div>
                @else
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.webhooks.table.name")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.webhooks.table.targetUrl")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.webhooks.table.status")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.webhooks.table.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(RealmWebhook webhook : webhooks)
                                    !{String webhookId = webhook.id().toString();}
                                    <tr>
                                        <td class="text-left text-sm font-medium text-foreground align-middle">
                                            ${webhook.name()}
                                        </td>
                                        <td class="text-left font-mono text-xs text-muted-foreground align-middle max-w-[20rem] truncate"
                                            title="${webhook.targetUrl()}">
                                            ${webhook.targetUrl()}
                                        </td>
                                        <td class="text-left align-middle whitespace-nowrap">
                                            @if(webhook.enabled())
                                                @template.tag.statusBadge(variant = "success", label = @`${localizer.localize("common.enabled")}`)
                                            @else
                                                @template.tag.statusBadge(variant = "neutral", label = @`${localizer.localize("common.disabled")}`)
                                            @endif
                                        </td>
                                        <td class="text-right align-middle whitespace-nowrap">
                                            <div id="webhook-actions-${webhookId}" class="dropdown-menu">
                                                <button type="button"
                                                        id="webhook-actions-${webhookId}-trigger"
                                                        class="btn"
                                                        data-variant="ghost"
                                                        data-size="icon-sm"
                                                        aria-haspopup="menu"
                                                        aria-controls="webhook-actions-${webhookId}-menu"
                                                        aria-expanded="false"
                                                        aria-label="${localizer.text("common.actions")}">
                                                    @template.tag.icon(name = "more-horizontal")
                                                </button>
                                                <div id="webhook-actions-${webhookId}-popover" data-popover data-align="end" aria-hidden="true" class="min-w-[11rem]">
                                                    <div role="menu" id="webhook-actions-${webhookId}-menu" aria-labelledby="webhook-actions-${webhookId}-trigger">
                                                        <a href="/admin/realms/${realm.name()}/webhooks?edit=${webhookId}" role="menuitem">
                                                            <span>${localizer.localize("admin.webhooks.action.edit")}</span>
                                                        </a>
                                                        <form method="post" action="/admin/realms/${realm.name()}/webhooks/${webhookId}/ping" class="w-full">
                                                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                            <button type="submit" role="menuitem" class="w-full text-left">
                                                                <span>${localizer.localize("admin.webhooks.action.ping")}</span>
                                                            </button>
                                                        </form>
                                                        <form method="post" action="/admin/realms/${realm.name()}/webhooks/${webhookId}/rotate-secret" class="w-full">
                                                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                            <button type="submit" role="menuitem" class="w-full text-left">
                                                                <span>${localizer.localize("admin.webhooks.action.rotateSecret")}</span>
                                                            </button>
                                                        </form>
                                                        <hr role="separator" />
                                                        <form method="post" action="/admin/realms/${realm.name()}/webhooks/${webhookId}/delete" class="w-full">
                                                            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                            <button type="button"
                                                                    role="menuitem"
                                                                    data-variant="destructive"
                                                                    class="w-full text-left"
                                                                    data-confirm-submit
                                                                    data-confirm-title="${localizer.text("admin.webhooks.delete.confirmTitle")}"
                                                                    data-confirm-message="${localizer.text("admin.webhooks.delete.confirmMessage", webhook.name())}"
                                                                    data-confirm-action="${localizer.text("admin.webhooks.action.delete")}">
                                                                <span>${localizer.localize("admin.webhooks.action.delete")}</span>
                                                            </button>
                                                        </form>
                                                    </div>
                                                </div>
                                            </div>
                                        </td>
                                    </tr>
                                @endfor
                            </tbody>
                        </table>
                    </div>
                @endif
            </section>

            <section class="rounded-xl border bg-card overflow-hidden">
                <div class="border-b px-5 py-4">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.webhooks.deliveries.title")}</h2>
                </div>

                @if(deliveries.isEmpty())
                    <div class="p-6">
                        <p class="text-sm text-muted-foreground">${localizer.localize("admin.webhooks.deliveries.empty")}</p>
                    </div>
                @else
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.webhooks.deliveries.timestamp")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.webhooks.deliveries.webhook")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.webhooks.deliveries.event")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.webhooks.deliveries.status")}</th>
                                    <th scope="col" class="text-right hidden md:table-cell">${localizer.localize("admin.webhooks.deliveries.httpStatus")}</th>
                                    <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.webhooks.deliveries.attempts")}</th>
                                    <th scope="col" class="text-left hidden lg:table-cell">${localizer.localize("admin.webhooks.deliveries.error")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.webhooks.table.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(WebhookDelivery delivery : deliveries)
                                    <tr>
                                        <td class="text-left text-xs text-muted-foreground tabular-nums whitespace-nowrap align-middle">
                                            ${AdminLayoutModel.formatTimestamp(delivery.createdAt())}
                                        </td>
                                        <td class="text-left text-sm text-foreground align-middle">
                                            ${webhookNames.getOrDefault(delivery.webhookId(), delivery.webhookId().toString())}
                                        </td>
                                        <td class="text-left font-mono text-xs text-foreground whitespace-nowrap align-middle">
                                            ${delivery.eventType()}
                                        </td>
                                        <td class="text-left whitespace-nowrap align-middle">
                                            @template.tag.statusBadge(variant = AdminWebhookController.statusBadgeTone(delivery.status()), extraClass = "font-mono", text = delivery.status().name())
                                        </td>
                                        <td class="text-right font-mono text-xs text-muted-foreground tabular-nums align-middle hidden md:table-cell">
                                            ${delivery.lastHttpStatus() != null ? delivery.lastHttpStatus().toString() : "—"}
                                        </td>
                                        <td class="text-right text-xs text-muted-foreground tabular-nums align-middle hidden lg:table-cell">
                                            ${delivery.attemptCount()}
                                        </td>
                                        <td class="text-left text-xs text-muted-foreground max-w-[16rem] truncate align-middle hidden lg:table-cell"
                                            title="${delivery.lastError() != null ? delivery.lastError() : ""}">
                                            ${delivery.lastError() != null ? delivery.lastError() : "—"}
                                        </td>
                                        <td class="text-right whitespace-nowrap align-middle">
                                            @if(delivery.isRetryable())
                                                <form method="post" action="/admin/realms/${realm.name()}/webhooks/deliveries/${delivery.id().toString()}/retry" class="inline">
                                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                    <button type="submit" class="btn" data-variant="outline" data-size="xs">
                                                        ${localizer.localize("admin.webhooks.action.retry")}
                                                    </button>
                                                </form>
                                            @else
                                                <span class="text-xs text-muted-foreground">—</span>
                                            @endif
                                        </td>
                                    </tr>
                                @endfor
                            </tbody>
                        </table>
                    </div>
                @endif
            </section>
        </div>
    `
)
