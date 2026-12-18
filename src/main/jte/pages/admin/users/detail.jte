@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param boolean hasPassword
@param String email = ""
@param String firstName = ""
@param String lastName = ""
@param String editErrorMessage = null
@param String editStatusMessage = null
@param String passwordErrorMessage = null
@param String passwordStatusMessage = null
@param String statusUpdateMessage = null
@param String deleteErrorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = user.username(),
    content = @`
        <div class="space-y-6">
            <div>
                <a href="/admin/realms/${realm.name()}/users" class="btn" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left")
                    <span>${localizer.localize("admin.users.action.backToList")}</span>
                </a>
            </div>

            <div class="flex items-center justify-between gap-4">
                <div class="space-y-1">
                    <h1 class="text-2xl font-semibold tracking-tight">${user.username()}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.description")}</p>
                </div>
            </div>

            <section class="rounded-xl border border-border bg-card p-6 space-y-4">
                <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.metadata.title")}</h2>
                <dl class="grid gap-4 sm:grid-cols-2">
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.users.field.username")}</dt>
                        <dd class="flex items-center gap-2">
                            <span class="font-mono text-xs text-foreground">${user.username()}</span>
                            <button type="button"
                                    class="btn"
                                    data-variant="ghost"
                                    data-size="icon-sm"
                                    data-copy-value="${user.username()}"
                                    aria-label="${localizer.text("common.copy")}"
                                    title="${localizer.text("common.copy")}"
                                    onclick="navigator.clipboard?.writeText(this.dataset.copyValue)">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.users.field.id")}</dt>
                        <dd class="flex items-center gap-2">
                            <span class="font-mono text-xs text-foreground">${user.id().toString()}</span>
                            <button type="button"
                                    class="btn"
                                    data-variant="ghost"
                                    data-size="icon-sm"
                                    data-copy-value="${user.id().toString()}"
                                    aria-label="${localizer.text("common.copy")}"
                                    title="${localizer.text("common.copy")}"
                                    onclick="navigator.clipboard?.writeText(this.dataset.copyValue)">
                                @template.tag.icon(name = "copy")
                            </button>
                        </dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.createdAt")}</dt>
                        <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(user.createdAt())}</dd>
                    </div>
                    <div class="space-y-1">
                        <dt class="text-xs font-medium text-muted-foreground">${localizer.localize("common.updatedAt")}</dt>
                        <dd class="text-sm text-foreground tabular-nums">${AdminLayoutModel.formatTimestamp(user.updatedAt())}</dd>
                    </div>
                </dl>
            </section>

            <section class="rounded-xl border border-border bg-card p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.detail.profile.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.detail.profile.description")}</p>
                </div>
                @template.pages.admin.users.editForm(
                    localizer = localizer,
                    layout = layout,
                    realm = realm,
                    user = user,
                    email = email,
                    firstName = firstName,
                    lastName = lastName,
                    editErrorMessage = editErrorMessage,
                    editStatusMessage = editStatusMessage
                )
            </section>

            @template.pages.admin.users.passwordSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                user = user,
                hasPassword = hasPassword,
                passwordErrorMessage = passwordErrorMessage,
                passwordStatusMessage = passwordStatusMessage
            )

            @template.pages.admin.users.statusSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                user = user,
                statusUpdateMessage = statusUpdateMessage
            )

            @template.pages.admin.users.dangerSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                user = user,
                deleteErrorMessage = deleteErrorMessage
            )
        </div>
    `
)
