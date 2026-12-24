@import java.net.URLEncoder
@import java.nio.charset.StandardCharsets
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.group.application.GroupSummary
@import com.yigitucun.warden.group.application.GroupSummaryPage
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param GroupSummaryPage groupPage
@param String searchQuery = ""
@param String statusMessage = null
@param String errorMessage = null

<div id="groups-section" class="space-y-4">
    @if(errorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${errorMessage}</section>
        </div>
    @endif

    @if(groupPage.items().isEmpty() && searchQuery.isEmpty())
        @template.components.empty_state(
            iconName = "groups",
            title = localizer.text("admin.groups.empty.title"),
            description = localizer.text("admin.groups.empty.description"),
            action = @`
                <a href="/admin/realms/${realm.name()}/groups/new" class="btn" data-variant="outline">
                    @template.tag.icon(name = "plus", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.groups.action.create")}</span>
                </a>
            `
        )
    @else
        <form method="get"
              action="/admin/realms/${realm.name()}/groups"
              hx-indicator="#groups-search-spinner, #groups-list-content"
              class="flex flex-col gap-2 sm:flex-row sm:items-center">
            <input type="hidden" name="size" value="${groupPage.pageSize()}">
            <label for="groups-search" class="sr-only">${localizer.localize("admin.groups.filter.placeholder")}</label>
            <div class="input-group input w-full sm:max-w-sm gap-1.5">
                <input id="groups-search"
                       type="search"
                       name="q"
                       value="${searchQuery}"
                       placeholder="${localizer.text("admin.groups.filter.placeholder")}">
                <span id="groups-search-spinner"
                      data-align="inline-end"
                      class="warden-search-spinner text-muted-foreground"
                      aria-hidden="true">
                    @template.tag.icon(name = "loader-circle", className = "size-4 shrink-0 motion-safe:animate-spin")
                </span>
            </div>
            <div class="flex items-center gap-2">
                <button type="submit" class="btn" data-variant="outline">${localizer.localize("admin.groups.filter.apply")}</button>
                @if(!searchQuery.isEmpty())
                    <a href="/admin/realms/${realm.name()}/groups?size=${groupPage.pageSize()}" class="btn" data-variant="ghost">
                        ${localizer.localize("admin.groups.filter.clear")}
                    </a>
                @endif
            </div>
        </form>

        <div id="groups-list-content" class="warden-search-target">
        @if(groupPage.items().isEmpty())
            @template.components.empty_state(
                iconName = "groups",
                title = localizer.text("admin.groups.emptySearch.title"),
                description = localizer.text("admin.groups.emptySearch.description", searchQuery)
            )
        @else
            <div class="rounded-xl border bg-card overflow-hidden">
                <div class="table-container" tabindex="0">
                    <table class="table">
                        <thead>
                            <tr>
                                <th scope="col" class="text-left">${localizer.localize("admin.groups.table.group")}</th>
                                <th scope="col" class="text-left hidden md:table-cell">${localizer.localize("admin.groups.table.description")}</th>
                                <th scope="col" class="text-right">${localizer.localize("admin.groups.table.members")}</th>
                                <th scope="col" class="text-right">${localizer.localize("admin.groups.table.roles")}</th>
                                <th scope="col" class="text-right hidden lg:table-cell">${localizer.localize("admin.groups.table.createdAt")}</th>
                                <th scope="col" class="text-right">${localizer.localize("admin.groups.table.actions")}</th>
                            </tr>
                        </thead>
                        <tbody>
                            @for(GroupSummary group : groupPage.items())
                                @template.pages.admin.groups.row(
                                    localizer = localizer,
                                    layout = layout,
                                    realm = realm,
                                    group = group
                                )
                            @endfor
                        </tbody>
                    </table>
                </div>

                <div class="border-t px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <p class="text-xs text-muted-foreground tabular-nums">
                        ${localizer.localize("admin.groups.pagination.summary", groupPage.page() + 1, Math.max(groupPage.totalPages(), 1), groupPage.totalItems())}
                    </p>
                    <div class="flex items-center gap-2">
                        @if(groupPage.hasPrevious())
                            <a href="/admin/realms/${realm.name()}/groups?page=${groupPage.page() - 1}&size=${groupPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                               class="btn"
                               data-variant="outline">
                                ${localizer.localize("admin.groups.pagination.previous")}
                            </a>
                        @else
                            <button type="button" class="btn" data-variant="outline" disabled>
                                ${localizer.localize("admin.groups.pagination.previous")}
                            </button>
                        @endif
                        @if(groupPage.hasNext())
                            <a href="/admin/realms/${realm.name()}/groups?page=${groupPage.page() + 1}&size=${groupPage.pageSize()}${searchQuery.isEmpty() ? "" : "&q=" + URLEncoder.encode(searchQuery, StandardCharsets.UTF_8)}"
                               class="btn"
                               data-variant="outline">
                                ${localizer.localize("admin.groups.pagination.next")}
                            </a>
                        @else
                            <button type="button" class="btn" data-variant="outline" disabled>
                                ${localizer.localize("admin.groups.pagination.next")}
                            </button>
                        @endif
                    </div>
                </div>
            </div>
        @endif
        </div>
    @endif
</div>
