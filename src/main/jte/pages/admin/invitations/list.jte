@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.invitation.application.InvitationPage
@import com.yigitucun.warden.invitation.domain.UserInvitationView
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param InvitationPage invitationPage
@param boolean emailProviderEnabled = false
@param boolean templateEnabled = true
@param String invitationErrorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.invitations.title"),
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.invitations.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.invitations.description", realm.name())}</p>
                </div>
                <a href="/admin/realms/${realm.name()}/invitations/new" class="btn shrink-0 self-start sm:self-auto" data-variant="primary">
                    @template.tag.icon(name = "send", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.invitations.action.invite")}</span>
                </a>
            </div>

            @if(!emailProviderEnabled)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-triangle")
                    <h2>${localizer.localize("admin.invitations.warning.emailDisabledTitle")}</h2>
                    <section>
                        <span>${localizer.localize("admin.invitations.warning.emailDisabledDescription")}</span>
                        <a href="/admin/realms/${realm.name()}/email" class="ms-1.5 font-medium underline underline-offset-4">
                            ${localizer.localize("admin.invitations.warning.configureEmail")}
                        </a>
                    </section>
                </div>
            @elseif(!templateEnabled)
                <div role="alert" class="alert">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("admin.invitations.warning.templateDisabledTitle")}</h2>
                    <section>
                        <span>${localizer.localize("admin.invitations.warning.templateDisabledDescription")}</span>
                        <a href="/admin/realms/${realm.name()}/email/templates/user-invitation" class="ms-1.5 font-medium underline underline-offset-4">
                            ${localizer.localize("admin.invitations.warning.configureTemplate")}
                        </a>
                    </section>
                </div>
            @endif

            @if(invitationErrorMessage != null && !invitationErrorMessage.isBlank())
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${invitationErrorMessage}</section>
                </div>
            @endif

            <div class="rounded-xl border bg-card overflow-hidden">
                @if(invitationPage.items().isEmpty())
                    <div class="p-6">
                        @template.components.empty_state(
                            iconName = "mail",
                            title = localizer.text("admin.invitations.empty.title"),
                            description = localizer.text("admin.invitations.empty.description"),
                            action = @`
                                <a href="/admin/realms/${realm.name()}/invitations/new" class="btn" data-variant="outline">
                                    @template.tag.icon(name = "send", dataIcon = "inline-start")
                                    <span>${localizer.localize("admin.invitations.action.invite")}</span>
                                </a>
                            `
                        )
                    </div>
                @else
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.invitations.table.email")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.invitations.table.status")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.invitations.table.roles")}</th>
                                    <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.invitations.table.createdAt")}</th>
                                    <th scope="col" class="text-right hidden md:table-cell">${localizer.localize("admin.invitations.table.expiresAt")}</th>
                                    <th scope="col" class="text-left hidden xl:table-cell">${localizer.localize("admin.invitations.table.createdBy")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.invitations.table.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(UserInvitationView invitation : invitationPage.items())
                                    @template.pages.admin.invitations.row(
                                        localizer = localizer,
                                        layout = layout,
                                        realm = realm,
                                        invitation = invitation
                                    )
                                @endfor
                            </tbody>
                        </table>
                    </div>

                    <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                        <p class="text-xs text-muted-foreground tabular-nums">
                            ${localizer.localize("admin.invitations.pagination.summary", invitationPage.page() + 1, Math.max(invitationPage.totalPages(), 1), invitationPage.totalItems())}
                        </p>
                        <div class="flex items-center gap-2">
                            @if(invitationPage.hasPrevious())
                                <a href="/admin/realms/${realm.name()}/invitations?page=${invitationPage.page() - 1}&size=${invitationPage.pageSize()}"
                                   class="btn"
                                   data-variant="outline">
                                    ${localizer.localize("admin.invitations.pagination.previous")}
                                </a>
                            @else
                                <button type="button" class="btn" data-variant="outline" disabled>
                                    ${localizer.localize("admin.invitations.pagination.previous")}
                                </button>
                            @endif
                            @if(invitationPage.hasNext())
                                <a href="/admin/realms/${realm.name()}/invitations?page=${invitationPage.page() + 1}&size=${invitationPage.pageSize()}"
                                   class="btn"
                                   data-variant="outline">
                                    ${localizer.localize("admin.invitations.pagination.next")}
                                </a>
                            @else
                                <button type="button" class="btn" data-variant="outline" disabled>
                                    ${localizer.localize("admin.invitations.pagination.next")}
                                </button>
                            @endif
                        </div>
                    </div>
                @endif
            </div>
        </div>
    `
)
