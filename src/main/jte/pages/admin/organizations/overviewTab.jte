@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.organization.domain.Organization
@import com.yigitucun.warden.organization.domain.OrganizationMetadataEntry
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Organization organization
@param List<OrganizationMetadataEntry> metadata = List.of()

!{
    String baseUrl = "/admin/realms/" + realm.name() + "/organizations/" + organization.publicId();
    String initialLogo = organization.logoUrl() != null ? organization.logoUrl() : "";
    String initialPrimary = organization.primaryColor() != null ? organization.primaryColor() : "";
    String initialBg = organization.pageBackgroundColor() != null ? organization.pageBackgroundColor() : "";
    boolean metadataAtLimit = metadata.size() >= Organization.MAX_METADATA_ENTRIES;
}

<div class="space-y-6">
    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
        <div class="space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.overview.basic.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.overview.basic.description")}</p>
        </div>

        <form method="post" action="${baseUrl}/basic" class="space-y-4">
            <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

            <div class="grid gap-4 sm:grid-cols-2">
                <div class="space-y-2">
                    <label for="org-edit-name" class="label">${localizer.localize("admin.organizations.field.name")}</label>
                    <input id="org-edit-name"
                           name="name"
                           type="text"
                           value="${organization.name()}"
                           class="input w-full font-mono text-xs"
                           required
                           maxlength="${Organization.MAX_NAME_LENGTH}"
                           autocomplete="off">
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.field.nameHelp")}</p>
                </div>
                <div class="space-y-2">
                    <label for="org-edit-display-name" class="label">${localizer.localize("admin.organizations.field.displayName")}</label>
                    <input id="org-edit-display-name"
                           name="displayName"
                           type="text"
                           value="${organization.displayName()}"
                           class="input w-full"
                           required
                           maxlength="${Organization.MAX_DISPLAY_NAME_LENGTH}"
                           autocomplete="off">
                </div>
            </div>

            <div class="flex items-center justify-end">
                <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
            </div>
        </form>
    </section>

    <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-5"
             data-org-branding-root
             data-initial-logo="${initialLogo}"
             data-initial-primary="${initialPrimary}"
             data-initial-bg="${initialBg}"
             data-initial-name="${organization.displayName()}">
        <div class="space-y-1">
            <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.overview.branding.title")}</h2>
            <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.overview.branding.description")}</p>
        </div>

        <div class="grid gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
            <form method="post" action="${baseUrl}/branding" class="space-y-4">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                <div class="space-y-2">
                    <label for="org-logo-url" class="label">${localizer.localize("admin.organizations.branding.field.logoUrl")}</label>
                    <input id="org-logo-url"
                           name="logoUrl"
                           type="text"
                           value="${initialLogo}"
                           class="input w-full font-mono text-xs"
                           placeholder="${localizer.text("admin.organizations.branding.field.logoUrlPlaceholder")}"
                           maxlength="${Organization.MAX_LOGO_URL_LENGTH}"
                           data-org-logo-input
                           autocomplete="off">
                    <p class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.branding.field.logoUrlHelp")}</p>
                </div>

                <div class="grid gap-4 sm:grid-cols-2">
                    <div class="space-y-1.5">
                        <label for="org-primary-color" class="label">${localizer.localize("admin.organizations.branding.field.primaryColor")}</label>
                        <div class="flex items-center gap-1.5">
                            <span class="color-swatch-wrap" data-empty="${initialPrimary.isEmpty() ? "true" : "false"}">
                                <input type="color"
                                       value="${initialPrimary.isEmpty() ? "#171717" : initialPrimary}"
                                       aria-label="${localizer.text("admin.organizations.branding.field.primaryColor")}"
                                       data-org-primary-picker
                                       class="color-swatch-input">
                            </span>
                            <input id="org-primary-color"
                                   name="primaryColor"
                                   type="text"
                                   maxlength="7"
                                   value="${initialPrimary}"
                                   placeholder="${localizer.text("admin.branding.color.defaultPlaceholder")}"
                                   data-org-primary-input
                                   class="input w-full font-mono text-xs"
                                   autocomplete="off">
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-xs"
                                    data-org-color-clear="org-primary-color"
                                    title="${localizer.text("admin.branding.action.clear")}"
                                    aria-label="${localizer.text("admin.branding.action.clear")} ${localizer.text("admin.organizations.branding.field.primaryColor")}">
                                @template.tag.icon(name = "close", className = "size-3.5 shrink-0")
                            </button>
                        </div>
                    </div>

                    <div class="space-y-1.5">
                        <label for="org-bg-color" class="label">${localizer.localize("admin.organizations.branding.field.pageBackgroundColor")}</label>
                        <div class="flex items-center gap-1.5">
                            <span class="color-swatch-wrap" data-empty="${initialBg.isEmpty() ? "true" : "false"}">
                                <input type="color"
                                       value="${initialBg.isEmpty() ? "#ffffff" : initialBg}"
                                       aria-label="${localizer.text("admin.organizations.branding.field.pageBackgroundColor")}"
                                       data-org-bg-picker
                                       class="color-swatch-input">
                            </span>
                            <input id="org-bg-color"
                                   name="pageBackgroundColor"
                                   type="text"
                                   maxlength="7"
                                   value="${initialBg}"
                                   placeholder="${localizer.text("admin.branding.color.defaultPlaceholder")}"
                                   data-org-bg-input
                                   class="input w-full font-mono text-xs"
                                   autocomplete="off">
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-xs"
                                    data-org-color-clear="org-bg-color"
                                    title="${localizer.text("admin.branding.action.clear")}"
                                    aria-label="${localizer.text("admin.branding.action.clear")} ${localizer.text("admin.organizations.branding.field.pageBackgroundColor")}">
                                @template.tag.icon(name = "close", className = "size-3.5 shrink-0")
                            </button>
                        </div>
                    </div>
                </div>

                <div class="flex items-center justify-end pt-2">
                    <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
                </div>
            </form>

            <div class="space-y-2">
                <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.organizations.branding.preview.title")}</p>
                <div class="branding-preview-surface rounded-xl border border-border p-5 flex items-center justify-center min-h-[15rem]"
                     data-preview-surface
                     data-preview-theme="light"
                     data-org-preview-surface>
                    <div class="branding-preview-card border w-full max-w-[16rem] p-4 space-y-3 shadow-xs">
                        <div class="flex items-center justify-center gap-2">
                            <img alt="${organization.displayName()}"
                                 class="hidden h-6 w-auto max-w-[120px] object-contain"
                                 data-org-preview-logo>
                            <span data-org-preview-default-logo class="inline-flex">
                                @template.tag.icon(name = "building-2", className = "size-4 shrink-0")
                            </span>
                            <span class="text-sm font-semibold truncate" data-org-preview-name>${organization.displayName()}</span>
                        </div>
                        <div class="space-y-2">
                            <div class="branding-preview-input text-xs">${localizer.localize("login.field.usernamePlaceholder")}</div>
                            <div class="branding-preview-input text-xs">••••••••</div>
                            <div class="branding-preview-btn-primary w-full text-xs">${localizer.localize("login.action.signIn")}</div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <section class="rounded-xl border bg-card overflow-hidden">
        <div class="border-b px-5 py-4 sm:px-6 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div class="space-y-1">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.organizations.metadata.title")}</h2>
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.metadata.description")}</p>
            </div>
            <span class="badge font-mono text-xs tabular-nums self-start sm:self-auto" data-variant="secondary">
                ${metadata.size()} / ${Organization.MAX_METADATA_ENTRIES}
            </span>
        </div>

        <div class="p-5 sm:p-6 space-y-4">
            <form method="post" action="${baseUrl}/metadata" class="grid gap-3 sm:grid-cols-[14rem_minmax(0,1fr)_auto] sm:items-end">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                <div class="space-y-1.5">
                    <label for="org-meta-key" class="label">${localizer.localize("admin.organizations.metadata.field.key")}</label>
                    <input id="org-meta-key"
                           name="metaKey"
                           type="text"
                           class="input w-full font-mono text-xs"
                           placeholder="${localizer.text("admin.organizations.metadata.field.keyPlaceholder")}"
                           maxlength="${Organization.MAX_METADATA_KEY_LENGTH}"
                           required
                           disabled="${metadataAtLimit}"
                           autocomplete="off">
                </div>
                <div class="space-y-1.5">
                    <label for="org-meta-value" class="label">${localizer.localize("admin.organizations.metadata.field.value")}</label>
                    <input id="org-meta-value"
                           name="metaValue"
                           type="text"
                           class="input w-full font-mono text-xs"
                           placeholder="${localizer.text("admin.organizations.metadata.field.valuePlaceholder")}"
                           maxlength="${Organization.MAX_METADATA_VALUE_LENGTH}"
                           disabled="${metadataAtLimit}"
                           autocomplete="off">
                </div>
                <button type="submit" class="btn" data-variant="outline" disabled="${metadataAtLimit}">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.organizations.metadata.action.add")}</span>
                </button>
            </form>

            @if(metadata.isEmpty())
                <p class="text-sm text-muted-foreground">${localizer.localize("admin.organizations.metadata.empty")}</p>
            @else
                <div class="rounded-lg border overflow-hidden">
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.organizations.metadata.field.key")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.organizations.metadata.field.value")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("common.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(OrganizationMetadataEntry entry : metadata)
                                    <tr>
                                        <td class="text-left align-middle font-mono text-xs font-medium text-foreground whitespace-nowrap">${entry.metaKey()}</td>
                                        <td class="text-left align-middle font-mono text-xs text-muted-foreground break-all">${entry.metaValue()}</td>
                                        <td class="text-right align-middle whitespace-nowrap">
                                            <form method="post"
                                                  action="${baseUrl}/metadata/delete"
                                                  data-confirm-title="${localizer.text("admin.organizations.metadata.confirm.deleteTitle")}"
                                                  data-confirm-message="${localizer.text("admin.organizations.metadata.confirm.delete", entry.metaKey())}"
                                                  data-confirm-label="${localizer.text("common.delete")}"
                                                  class="inline">
                                                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                                                <input type="hidden" name="metaKey" value="${entry.metaKey()}">
                                                <button type="submit" class="btn" data-variant="ghost" data-size="icon-sm" aria-label="${localizer.text("common.delete")} ${entry.metaKey()}">
                                                    @template.tag.icon(name = "trash", className = "size-4 shrink-0 text-destructive")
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
    </section>

    <div class="space-y-3 pt-2">
        <div class="space-y-0.5">
            <h2 class="text-base font-semibold tracking-tight text-destructive">${localizer.localize("admin.organizations.danger.title")}</h2>
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.danger.sectionDescription")}</p>
        </div>

        <section class="rounded-xl border border-destructive/35 bg-destructive/[0.03] dark:bg-destructive/[0.06] p-5 sm:p-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h3 class="text-sm font-semibold text-destructive">${localizer.localize("admin.organizations.danger.deleteTitle")}</h3>
                    <p class="text-sm text-muted-foreground break-words">${localizer.localize("admin.organizations.danger.description")}</p>
                </div>

                <form method="post"
                      action="${baseUrl}/delete"
                      data-confirm-title="${localizer.text("admin.organizations.danger.deleteTitle")}"
                      data-confirm-message="${localizer.text("admin.organizations.danger.confirm", organization.displayName())}"
                      data-confirm-label="${localizer.text("admin.organizations.danger.deleteAction")}"
                      class="shrink-0">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <button type="submit" class="btn" data-variant="destructive">
                        @template.tag.icon(name = "trash", dataIcon = "inline-start")
                        <span>${localizer.localize("admin.organizations.danger.deleteAction")}</span>
                    </button>
                </form>
            </div>
        </section>
    </div>
</div>
