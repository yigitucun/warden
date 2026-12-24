@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.domain.Group
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.user.application.UserPage
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Group group
@param String name = ""
@param String description = ""
@param UserPage memberPage
@param String memberSearchQuery = ""
@param List<Role> assignedRoles = List.of()
@param List<Role> availableRoles = List.of()
@param String editErrorMessage = null
@param String editStatusMessage = null
@param String membersErrorMessage = null
@param String membersStatusMessage = null
@param String rolesErrorMessage = null
@param String rolesStatusMessage = null
@param String deleteErrorMessage = null

!{String groupId = group.id().toString();}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = group.name(),
    content = @`
        <div class="max-w-4xl mx-auto space-y-6">
            <div class="space-y-2">
                <a href="/admin/realms/${realm.name()}/groups" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.groups.action.backToList")}</span>
                </a>
                <div class="space-y-1">
                    <div class="flex flex-wrap items-center gap-2">
                        <h1 class="text-2xl font-semibold tracking-tight font-mono break-words">${group.name()}</h1>
                    </div>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.description")}</p>
                </div>
            </div>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.groups.detail.metadata.title")}</h2>
                <dl class="grid gap-4 lg:grid-cols-2">
                    <div class="space-y-1 min-w-0">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.groups.field.id")}</dt>
                        <dd class="flex items-center gap-1.5 min-w-0">
                            <span class="font-mono text-xs text-foreground break-all">${groupId}</span>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-xs"
                                    data-copy-value="${groupId}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.groups.field.id")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1 min-w-0">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.groups.field.name")}</dt>
                        <dd class="flex items-center gap-1.5 min-w-0">
                            <span class="font-mono text-xs text-foreground break-all">${group.name()}</span>
                            <button type="button"
                                    class="btn shrink-0"
                                    data-variant="ghost"
                                    data-size="icon-xs"
                                    data-copy-value="${group.name()}"
                                    data-copied-label="${localizer.text("common.copied")}"
                                    aria-label="${localizer.text("common.copy")} ${localizer.text("admin.groups.field.name")}"
                                    title="${localizer.text("common.copy")}">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.createdAt")}</dt>
                        <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(group.createdAt())}</dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.updatedAt")}</dt>
                        <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(group.updatedAt())}</dd>
                    </div>
                </dl>
            </section>

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.groups.detail.settings.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.groups.detail.settings.description")}</p>
                </div>
                @template.pages.admin.groups.editForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    group = group,
                    name = name,
                    description = description,
                    editErrorMessage = editErrorMessage,
                    editStatusMessage = editStatusMessage
                )
            </section>

            @template.pages.admin.groups.membersSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                group = group,
                memberPage = memberPage,
                memberSearchQuery = memberSearchQuery,
                membersErrorMessage = membersErrorMessage,
                membersStatusMessage = membersStatusMessage
            )

            @template.pages.admin.groups.rolesSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                group = group,
                assignedRoles = assignedRoles,
                availableRoles = availableRoles,
                rolesErrorMessage = rolesErrorMessage,
                rolesStatusMessage = rolesStatusMessage
            )

            @template.pages.admin.groups.dangerSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                group = group,
                deleteErrorMessage = deleteErrorMessage
            )
        </div>
    `
)
