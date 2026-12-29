@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.ClaimTemplateRule
@import com.yigitucun.warden.client.domain.ClaimTemplateSource
@import com.yigitucun.warden.client.domain.ClaimTemplateTarget
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param OAuth2Client client
@param List<ClaimTemplateRule> claimTemplates = List.of()
@param String claimTemplateErrorMessage = null
@param String claimTemplateStatusMessage = null
@param String claimTemplateFormName = ""
@param String claimTemplateFormSource = "USER_PUBLIC_METADATA"
@param String claimTemplateFormPath = ""
@param String claimTemplateFormStaticValue = ""
@param String claimTemplateFormStaticType = "string"
@param String claimTemplateFormTarget = "ACCESS_TOKEN"

!{String baseUrl = "/admin/realms/" + realm.name() + "/clients/" + client.id().toString() + "/claim-templates";}

<div id="client-claim-templates-tab" class="space-y-6">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.clients.claimTemplates.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.clients.claimTemplates.description")}</p>
    </div>

    @if(claimTemplateErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${claimTemplateErrorMessage}</section>
        </div>
    @endif

    @if(claimTemplateStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${claimTemplateStatusMessage}</h2>
        </div>
    @endif

    <div class="rounded-xl border bg-card overflow-hidden">
        @if(claimTemplates == null || claimTemplates.isEmpty())
            <div class="p-6">
                @template.components.empty_state(
                    iconName = "braces",
                    title = localizer.text("admin.clients.claimTemplates.empty.title"),
                    description = localizer.text("admin.clients.claimTemplates.empty.description"),
                    bordered = false
                )
            </div>
        @else
            <div class="table-container" tabindex="0">
                <table class="table">
                    <thead>
                        <tr>
                            <th scope="col" class="text-left">${localizer.localize("admin.clients.claimTemplates.table.claimName")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.clients.claimTemplates.table.source")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.clients.claimTemplates.table.value")}</th>
                            <th scope="col" class="text-left">${localizer.localize("admin.clients.claimTemplates.table.target")}</th>
                            <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                        </tr>
                    </thead>
                    <tbody>
                        @for(int i = 0; i < claimTemplates.size(); i++)
                            !{ClaimTemplateRule rule = claimTemplates.get(i);}
                            !{String deleteBtnId = "delete-claim-template-" + i;}
                            <tr>
                                <td class="text-left font-mono text-xs text-foreground whitespace-nowrap">${rule.claimName()}</td>
                                <td class="text-left whitespace-nowrap">
                                    <span class="badge font-mono" data-variant="secondary">${rule.source().name()}</span>
                                </td>
                                <td class="text-left font-mono text-xs text-muted-foreground max-w-[16rem] truncate">
                                    @if(rule.path() != null)
                                        ${rule.path()}
                                    @elseif(rule.staticValue() != null)
                                        ${rule.staticValue().toString()}
                                    @else
                                        —
                                    @endif
                                </td>
                                <td class="text-left whitespace-nowrap">
                                    <span class="badge font-mono" data-variant="outline">${rule.target().name()}</span>
                                </td>
                                <td class="text-right whitespace-nowrap">
                                    <form method="post"
                                          action="${baseUrl}/${i}/delete"
                                          hx-post="${baseUrl}/${i}/delete"
                                          hx-target="#client-claim-templates-tab"
                                          hx-swap="outerHTML"
                                          hx-disabled-elt="#${deleteBtnId}"
                                          class="inline-flex">
                                        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                        <button id="${deleteBtnId}"
                                                type="submit"
                                                class="btn"
                                                data-variant="ghost"
                                                data-size="icon-xs"
                                                aria-label="${localizer.text("admin.clients.claimTemplates.action.remove", rule.claimName())}"
                                                title="${localizer.text("common.delete")}">
                                            @template.tag.icon(name = "trash", className = "size-3.5 shrink-0")
                                        </button>
                                    </form>
                                </td>
                            </tr>
                        @endfor
                    </tbody>
                </table>
            </div>
        @endif
    </div>

    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
        <div class="space-y-1">
            <h3 class="text-sm font-semibold text-foreground">${localizer.localize("admin.clients.claimTemplates.add.title")}</h3>
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.claimTemplates.safetyNote")}</p>
        </div>

        <form method="post"
              action="${baseUrl}"
              hx-post="${baseUrl}"
              hx-target="#client-claim-templates-tab"
              hx-swap="outerHTML"
              hx-disabled-elt="#add-claim-template-btn"
              class="space-y-4">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

            <div class="grid gap-4 grid-cols-1 md:grid-cols-2">
                <div class="space-y-2">
                    <label for="claim-template-name" class="label">${localizer.localize("admin.clients.claimTemplates.field.claimName")}</label>
                    <input id="claim-template-name"
                           name="claimName"
                           type="text"
                           value="${claimTemplateFormName}"
                           maxlength="128"
                           required
                           class="input w-full font-mono text-xs"
                           placeholder="plan_tier"
                           autocomplete="off">
                </div>

                <div class="space-y-2">
                    <label for="claim-template-target" class="label">${localizer.localize("admin.clients.claimTemplates.field.target")}</label>
                    <select id="claim-template-target" name="target" class="select w-full">
                        @for(ClaimTemplateTarget targetOption : ClaimTemplateTarget.values())
                            <option value="${targetOption.name()}" selected="${targetOption.name().equals(claimTemplateFormTarget)}">${localizer.localize("admin.clients.claimTemplates.target." + targetOption.name())}</option>
                        @endfor
                    </select>
                </div>

                <div class="space-y-2">
                    <label for="claim-template-source" class="label">${localizer.localize("admin.clients.claimTemplates.field.source")}</label>
                    <select id="claim-template-source" name="source" class="select w-full">
                        @for(ClaimTemplateSource sourceOption : ClaimTemplateSource.values())
                            <option value="${sourceOption.name()}" selected="${sourceOption.name().equals(claimTemplateFormSource)}">${localizer.localize("admin.clients.claimTemplates.source." + sourceOption.name())}</option>
                        @endfor
                    </select>
                </div>

                <div class="space-y-2">
                    <label for="claim-template-path" class="label">${localizer.localize("admin.clients.claimTemplates.field.path")}</label>
                    <input id="claim-template-path"
                           name="path"
                           type="text"
                           value="${claimTemplateFormPath}"
                           maxlength="128"
                           class="input w-full font-mono text-xs"
                           placeholder="billing.plan"
                           autocomplete="off">
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.clients.claimTemplates.field.pathHelp")}</p>
                </div>

                <div class="space-y-2">
                    <label for="claim-template-static-value" class="label">${localizer.localize("admin.clients.claimTemplates.field.staticValue")}</label>
                    <input id="claim-template-static-value"
                           name="staticValue"
                           type="text"
                           value="${claimTemplateFormStaticValue}"
                           maxlength="256"
                           class="input w-full font-mono text-xs"
                           placeholder="b2b"
                           autocomplete="off">
                </div>

                <div class="space-y-2">
                    <label for="claim-template-static-type" class="label">${localizer.localize("admin.clients.claimTemplates.field.staticType")}</label>
                    <select id="claim-template-static-type" name="staticValueType" class="select w-full">
                        <option value="string" selected="${"string".equalsIgnoreCase(claimTemplateFormStaticType)}">${localizer.localize("admin.clients.claimTemplates.staticType.string")}</option>
                        <option value="boolean" selected="${"boolean".equalsIgnoreCase(claimTemplateFormStaticType)}">${localizer.localize("admin.clients.claimTemplates.staticType.boolean")}</option>
                    </select>
                </div>
            </div>

            <div class="flex items-center justify-end pt-2">
                <button id="add-claim-template-btn" type="submit" class="btn" data-variant="primary">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.clients.claimTemplates.action.add")}</span>
                </button>
            </div>
        </form>
    </section>
</div>
