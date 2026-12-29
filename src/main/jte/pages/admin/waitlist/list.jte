@import java.util.List
@import com.yigitucun.warden.accesscontrol.application.WaitlistPage
@import com.yigitucun.warden.accesscontrol.domain.WaitlistEntry
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param WaitlistPage waitlistPage
@param String selectedStatus = ""
@param String searchQuery = ""
@param List<Role> roles = List.of()
@param List<OAuth2Client> clients = List.of()
@param boolean emailProviderEnabled = false
@param boolean templateEnabled = true
@param String waitlistErrorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.waitlist.title"),
    content = @`
        <div class="space-y-6">
            <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div class="space-y-1 min-w-0">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.waitlist.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.waitlist.description", realm.name())}</p>
                </div>
                <a href="/admin/realms/${realm.name()}" class="btn shrink-0 self-start sm:self-auto" data-variant="outline">
                    @template.tag.icon(name = "settings", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.accessMode.label")}</span>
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
                        <a href="/admin/realms/${realm.name()}/email-templates/USER_INVITATION" class="ms-1.5 font-medium underline underline-offset-4">
                            ${localizer.localize("admin.invitations.warning.configureTemplate")}
                        </a>
                    </section>
                </div>
            @endif

            @if(waitlistErrorMessage != null && !waitlistErrorMessage.isBlank())
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${waitlistErrorMessage}</section>
                </div>
            @endif

            <form method="get" action="/admin/realms/${realm.name()}/waitlist" class="flex flex-col gap-3 sm:flex-row sm:items-center">
                <input type="search"
                       name="q"
                       value="${searchQuery}"
                       class="input w-full sm:max-w-xs"
                       placeholder="${localizer.text("admin.waitlist.filter.searchPlaceholder")}"
                       aria-label="${localizer.text("admin.waitlist.filter.searchPlaceholder")}">
                <select name="status" class="select w-full sm:w-44" aria-label="${localizer.text("admin.waitlist.table.status")}">
                    <option value="" selected="${selectedStatus.isEmpty()}">${localizer.localize("admin.waitlist.filter.allStatuses")}</option>
                    <option value="PENDING" selected="${"PENDING".equals(selectedStatus)}">${localizer.localize("admin.waitlist.statusLabel.PENDING")}</option>
                    <option value="APPROVED" selected="${"APPROVED".equals(selectedStatus)}">${localizer.localize("admin.waitlist.statusLabel.APPROVED")}</option>
                    <option value="INVITED" selected="${"INVITED".equals(selectedStatus)}">${localizer.localize("admin.waitlist.statusLabel.INVITED")}</option>
                    <option value="REJECTED" selected="${"REJECTED".equals(selectedStatus)}">${localizer.localize("admin.waitlist.statusLabel.REJECTED")}</option>
                </select>
                <button type="submit" class="btn shrink-0" data-variant="outline">${localizer.localize("admin.waitlist.filter.apply")}</button>
            </form>

            @if(waitlistPage.items().isEmpty())
                @template.components.empty_state(
                    iconName = "users",
                    title = localizer.text("admin.waitlist.empty.title"),
                    description = localizer.text("admin.waitlist.empty.description")
                )
            @else
                <div class="warden-table-card">
                    <div class="table-container" tabindex="0">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th scope="col" class="text-left">${localizer.localize("admin.waitlist.table.email")}</th>
                                    <th scope="col" class="text-left hidden md:table-cell">${localizer.localize("admin.waitlist.table.name")}</th>
                                    <th scope="col" class="text-left">${localizer.localize("admin.waitlist.table.status")}</th>
                                    <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.waitlist.table.createdAt")}</th>
                                    <th scope="col" class="text-right">${localizer.localize("admin.waitlist.table.actions")}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @for(WaitlistEntry entry : waitlistPage.items())
                                    @template.pages.admin.waitlist.row(
                                        localizer = localizer,
                                        layout = layout,
                                        realm = realm,
                                        entry = entry,
                                        roles = roles,
                                        clients = clients
                                    )
                                @endfor
                            </tbody>
                        </table>
                    </div>

                    <div class="warden-table-footer">
                        <p class="text-xs text-muted-foreground tabular-nums">
                            ${localizer.localize("admin.invitations.pagination.summary", waitlistPage.page() + 1, Math.max(waitlistPage.totalPages(), 1), waitlistPage.totalItems())}
                        </p>
                        <div class="flex items-center gap-2">
                            @if(waitlistPage.hasPrevious())
                                <a href="/admin/realms/${realm.name()}/waitlist?page=${waitlistPage.page() - 1}&size=${waitlistPage.pageSize()}&status=${selectedStatus}&q=${searchQuery}"
                                   class="btn"
                                   data-variant="outline">
                                    ${localizer.localize("admin.invitations.pagination.previous")}
                                </a>
                            @else
                                <button type="button" class="btn" data-variant="outline" disabled>
                                    ${localizer.localize("admin.invitations.pagination.previous")}
                                </button>
                            @endif
                            @if(waitlistPage.hasNext())
                                <a href="/admin/realms/${realm.name()}/waitlist?page=${waitlistPage.page() + 1}&size=${waitlistPage.pageSize()}&status=${selectedStatus}&q=${searchQuery}"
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
                </div>
            @endif
        </div>
    `
)
