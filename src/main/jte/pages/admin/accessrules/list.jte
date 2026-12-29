@import java.util.List
@import com.yigitucun.warden.accesscontrol.domain.RealmAccessRule
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param List<RealmAccessRule> blockRules = List.of()
@param List<RealmAccessRule> allowRules = List.of()
@param String ruleType = "BLOCK"
@param String matchType = "DOMAIN"
@param String value = ""
@param String reason = ""
@param String errorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.accessRules.title"),
    content = @`
        <div class="max-w-5xl mx-auto space-y-6">
            <div class="space-y-1">
                <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.accessRules.title")}</h1>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.accessRules.description", realm.name())}</p>
            </div>

            @if(errorMessage != null && !errorMessage.isBlank())
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            <section class="rounded-xl border border-border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-0.5">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.accessRules.add.title")}</h2>
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.accessRules.add.help")}</p>
                </div>
                <form method="post" action="/admin/realms/${realm.name()}/access-rules" class="grid gap-4 sm:grid-cols-12 sm:items-end">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <div class="space-y-2 sm:col-span-2">
                        <label for="rule-type" class="label">${localizer.localize("admin.accessRules.field.type")}</label>
                        <select id="rule-type" name="ruleType" class="select w-full">
                            <option value="BLOCK" selected="${"BLOCK".equals(ruleType)}">${localizer.localize("admin.accessRules.type.BLOCK")}</option>
                            <option value="ALLOW" selected="${"ALLOW".equals(ruleType)}">${localizer.localize("admin.accessRules.type.ALLOW")}</option>
                        </select>
                    </div>
                    <div class="space-y-2 sm:col-span-2">
                        <label for="rule-match-type" class="label">${localizer.localize("admin.accessRules.field.match")}</label>
                        <select id="rule-match-type" name="matchType" class="select w-full">
                            <option value="DOMAIN" selected="${"DOMAIN".equals(matchType)}">${localizer.localize("admin.accessRules.match.DOMAIN")}</option>
                            <option value="EMAIL" selected="${"EMAIL".equals(matchType)}">${localizer.localize("admin.accessRules.match.EMAIL")}</option>
                        </select>
                    </div>
                    <div class="space-y-2 sm:col-span-4">
                        <label for="rule-value" class="label">${localizer.localize("admin.accessRules.field.value")}</label>
                        <input id="rule-value"
                               name="value"
                               type="text"
                               value="${value}"
                               class="input w-full"
                               placeholder="${localizer.text("admin.accessRules.field.valuePlaceholder")}"
                               required>
                    </div>
                    <div class="space-y-2 sm:col-span-3">
                        <label for="rule-reason" class="label">${localizer.localize("admin.accessRules.field.reason")}</label>
                        <input id="rule-reason"
                               name="reason"
                               type="text"
                               value="${reason}"
                               maxlength="500"
                               class="input w-full"
                               placeholder="${localizer.text("admin.accessRules.field.reasonPlaceholder")}">
                    </div>
                    <div class="sm:col-span-1">
                        <button type="submit" class="btn w-full" data-variant="primary">${localizer.localize("admin.accessRules.action.add")}</button>
                    </div>
                </form>
            </section>

            <div class="space-y-3">
                <div class="space-y-0.5">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.accessRules.blocklist.title")}</h2>
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.accessRules.blocklist.description")}</p>
                </div>
                @if(blockRules.isEmpty())
                    @template.components.empty_state(
                        iconName = "shield-ban",
                        title = localizer.text("admin.accessRules.blocklist.emptyTitle"),
                        description = localizer.text("admin.accessRules.blocklist.emptyDescription")
                    )
                @else
                    <div class="warden-table-card">
                        <div class="table-container" tabindex="0">
                            <table class="table">
                                <thead>
                                    <tr>
                                        <th scope="col" class="text-left">${localizer.localize("admin.accessRules.field.match")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.accessRules.field.value")}</th>
                                        <th scope="col" class="text-left hidden md:table-cell">${localizer.localize("admin.accessRules.field.reason")}</th>
                                        <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("common.createdAt")}</th>
                                        <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @for(RealmAccessRule rule : blockRules)
                                        <tr>
                                            <td class="align-middle text-left">
                                                <span class="badge" data-variant="secondary">${localizer.localize("admin.accessRules.match." + rule.matchType().name())}</span>
                                            </td>
                                            <td class="align-middle text-left font-mono text-xs text-foreground">${rule.value()}</td>
                                            <td class="align-middle text-left hidden md:table-cell text-xs text-muted-foreground">${rule.reason() != null ? rule.reason() : "—"}</td>
                                            <td class="align-middle text-right hidden lg:table-cell text-xs text-muted-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(rule.createdAt())}</td>
                                            <td class="align-middle text-right">
                                                <form method="post" action="/admin/realms/${realm.name()}/access-rules/${rule.id().toString()}/delete" class="inline">
                                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                    <button type="submit"
                                                            class="btn text-destructive"
                                                            data-variant="ghost"
                                                            data-size="icon-sm"
                                                            aria-label="${localizer.text("common.delete")} ${rule.value()}"
                                                            title="${localizer.text("common.delete")}">
                                                        @template.tag.icon(name = "trash")
                                                    </button>
                                                </form>
                                            </td>
                                        </tr>
                                    @endfor
                                </tbody>
                            </table>
                        </div>
                    </div>
                @endif
            </div>

            <div class="space-y-3">
                <div class="space-y-0.5">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.accessRules.allowlist.title")}</h2>
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.accessRules.allowlist.description")}</p>
                </div>
                @if(allowRules.isEmpty())
                    @template.components.empty_state(
                        iconName = "shield-check",
                        title = localizer.text("admin.accessRules.allowlist.emptyTitle"),
                        description = localizer.text("admin.accessRules.allowlist.emptyDescription")
                    )
                @else
                    <div class="warden-table-card">
                        <div class="table-container" tabindex="0">
                            <table class="table">
                                <thead>
                                    <tr>
                                        <th scope="col" class="text-left">${localizer.localize("admin.accessRules.field.match")}</th>
                                        <th scope="col" class="text-left">${localizer.localize("admin.accessRules.field.value")}</th>
                                        <th scope="col" class="text-left hidden md:table-cell">${localizer.localize("admin.accessRules.field.reason")}</th>
                                        <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("common.createdAt")}</th>
                                        <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @for(RealmAccessRule rule : allowRules)
                                        <tr>
                                            <td class="align-middle text-left">
                                                <span class="badge" data-variant="secondary">${localizer.localize("admin.accessRules.match." + rule.matchType().name())}</span>
                                            </td>
                                            <td class="align-middle text-left font-mono text-xs text-foreground">${rule.value()}</td>
                                            <td class="align-middle text-left hidden md:table-cell text-xs text-muted-foreground">${rule.reason() != null ? rule.reason() : "—"}</td>
                                            <td class="align-middle text-right hidden lg:table-cell text-xs text-muted-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(rule.createdAt())}</td>
                                            <td class="align-middle text-right">
                                                <form method="post" action="/admin/realms/${realm.name()}/access-rules/${rule.id().toString()}/delete" class="inline">
                                                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                    <button type="submit"
                                                            class="btn text-destructive"
                                                            data-variant="ghost"
                                                            data-size="icon-sm"
                                                            aria-label="${localizer.text("common.delete")} ${rule.value()}"
                                                            title="${localizer.text("common.delete")}">
                                                        @template.tag.icon(name = "trash")
                                                    </button>
                                                </form>
                                            </td>
                                        </tr>
                                    @endfor
                                </tbody>
                            </table>
                        </div>
                    </div>
                @endif
            </div>
        </div>
    `
)
