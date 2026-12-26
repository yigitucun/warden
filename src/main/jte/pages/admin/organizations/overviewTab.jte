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

        <div class="grid gap-6 lg:grid-cols-2 lg:items-stretch">
            <form method="post" action="${baseUrl}/branding" class="flex flex-col justify-between gap-5">
                <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                <div class="space-y-5">
                    <div class="space-y-2">
                        <label for="org-logo-url" class="label">${localizer.localize("admin.organizations.branding.field.logo")}</label>
                        <div class="rounded-lg border border-input bg-background overflow-hidden transition-colors focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/50 dark:bg-input/30">
                            <div class="flex items-center justify-center min-h-[7rem] p-4 bg-muted/30 border-b border-border">
                                <img alt="${organization.displayName()}"
                                     class="max-h-14 max-w-[180px] object-contain hidden"
                                     hidden
                                     data-org-logo-img>
                                <div class="flex items-center justify-center size-12 rounded-lg border border-border bg-card text-muted-foreground"
                                     data-org-logo-fallback
                                     aria-hidden="true">
                                    @template.tag.icon(name = "building-2", className = "size-6 shrink-0")
                                </div>
                            </div>
                            <div class="input-group border-0 rounded-none shadow-none bg-transparent dark:bg-transparent focus-within:ring-0 focus-within:border-transparent">
                                <input id="org-logo-url"
                                       name="logoUrl"
                                       type="text"
                                       value="${initialLogo}"
                                       class="font-mono text-xs"
                                       placeholder="${localizer.text("admin.organizations.branding.field.logoUrlPlaceholder")}"
                                       maxlength="${Organization.MAX_LOGO_URL_LENGTH}"
                                       data-org-logo-input
                                       autocomplete="off">
                                <span data-align="start" aria-hidden="true">
                                    @template.tag.icon(name = "link-2", className = "size-4 shrink-0")
                                </span>
                            </div>
                        </div>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.organizations.branding.field.logoUrlHelp")}</p>
                    </div>

                    <div class="grid gap-4 sm:grid-cols-2">
                        <div class="space-y-1.5">
                            <label for="org-primary-color" class="label">${localizer.localize("admin.organizations.branding.field.primaryColor")}</label>
                            <div class="input-group w-full">
                                <input id="org-primary-color"
                                       name="primaryColor"
                                       type="text"
                                       maxlength="7"
                                       value="${initialPrimary}"
                                       placeholder="${localizer.text("admin.branding.color.defaultPlaceholder")}"
                                       data-org-primary-input
                                       class="font-mono text-xs"
                                       autocomplete="off">
                                <span data-align="start">
                                    <span class="org-color-swatch" data-empty="${initialPrimary.isEmpty() ? "true" : "false"}">
                                        <input type="color"
                                               value="${initialPrimary.isEmpty() ? "#171717" : initialPrimary}"
                                               aria-label="${localizer.text("admin.organizations.branding.field.primaryColor")}"
                                               data-org-primary-picker
                                               class="color-swatch-input">
                                    </span>
                                </span>
                                <button type="button"
                                        data-align="end"
                                        class="btn text-xs text-muted-foreground"
                                        data-variant="ghost"
                                        data-size="xs"
                                        data-org-color-clear="org-primary-color"
                                        title="${localizer.text("admin.branding.action.clear")}"
                                        aria-label="${localizer.text("admin.branding.action.clear")} ${localizer.text("admin.organizations.branding.field.primaryColor")}">
                                    ${localizer.localize("admin.branding.color.defaultPlaceholder")}
                                </button>
                            </div>
                        </div>

                        <div class="space-y-1.5">
                            <label for="org-bg-color" class="label">${localizer.localize("admin.organizations.branding.field.pageBackgroundColor")}</label>
                            <div class="input-group w-full">
                                <input id="org-bg-color"
                                       name="pageBackgroundColor"
                                       type="text"
                                       maxlength="7"
                                       value="${initialBg}"
                                       placeholder="${localizer.text("admin.branding.color.defaultPlaceholder")}"
                                       data-org-bg-input
                                       class="font-mono text-xs"
                                       autocomplete="off">
                                <span data-align="start">
                                    <span class="org-color-swatch" data-empty="${initialBg.isEmpty() ? "true" : "false"}">
                                        <input type="color"
                                               value="${initialBg.isEmpty() ? "#ffffff" : initialBg}"
                                               aria-label="${localizer.text("admin.organizations.branding.field.pageBackgroundColor")}"
                                               data-org-bg-picker
                                               class="color-swatch-input">
                                    </span>
                                </span>
                                <button type="button"
                                        data-align="end"
                                        class="btn text-xs text-muted-foreground"
                                        data-variant="ghost"
                                        data-size="xs"
                                        data-org-color-clear="org-bg-color"
                                        title="${localizer.text("admin.branding.action.clear")}"
                                        aria-label="${localizer.text("admin.branding.action.clear")} ${localizer.text("admin.organizations.branding.field.pageBackgroundColor")}">
                                    ${localizer.localize("admin.branding.color.defaultPlaceholder")}
                                </button>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="flex items-center justify-end pt-1">
                    <button type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
                </div>
            </form>

            <div class="flex flex-col gap-2 min-w-0">
                <div class="org-mock-preview-surface rounded-xl border border-border p-6 flex items-center justify-center flex-1 min-h-[20rem]"
                     data-preview-surface
                     data-preview-theme="light"
                     data-org-preview-surface>
                    <div class="org-mock-login-card w-full max-w-[17rem] rounded-xl border p-5 space-y-4">
                        <div class="flex items-center justify-center h-10">
                            <img alt="${organization.displayName()}"
                                 class="max-h-9 max-w-[140px] object-contain hidden"
                                 hidden
                                 data-org-preview-logo>
                            <div class="org-mock-fallback-icon"
                                 data-org-preview-default-logo
                                 aria-hidden="true">
                                @template.tag.icon(name = "building-2", className = "size-4 shrink-0")
                            </div>
                        </div>
                        <div class="space-y-1.5">
                            <div class="org-mock-skeleton h-3 w-28 mx-auto rounded-full"></div>
                            <div class="org-mock-skeleton-muted h-2 w-40 mx-auto rounded-full"></div>
                        </div>
                        <div class="space-y-2.5">
                            <div class="org-mock-input-skeleton">
                                <span class="org-mock-skeleton-muted h-2 w-24 rounded-full"></span>
                            </div>
                            <div class="org-mock-input-skeleton">
                                <span class="org-mock-skeleton-muted h-2 w-20 rounded-full"></span>
                            </div>
                        </div>
                        <div class="org-mock-link-skeleton h-2 w-20 rounded-full"></div>
                        <div class="org-mock-cta w-full">
                            <span class="org-mock-cta-bar h-2 w-16 rounded-full"></span>
                        </div>
                    </div>
                </div>
                <div class="text-center space-y-0.5">
                    <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.organizations.branding.preview.title")}</p>
                    <p class="text-[11px] text-muted-foreground/80">${localizer.localize("admin.organizations.branding.preview.caption")}</p>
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
