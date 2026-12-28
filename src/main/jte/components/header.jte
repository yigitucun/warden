@import com.yigitucun.warden.admin.web.AdminBreadcrumbItem
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout

<header class="relative z-10 h-14 border-b px-4 sm:px-6 flex items-center gap-2 sm:gap-3 bg-background">
    <button type="button"
            class="btn shrink-0"
            data-variant="ghost"
            data-size="icon-sm"
            aria-controls="sidebar"
            aria-expanded="true"
            aria-label="${localizer.text("admin.header.toggleSidebar")}"
            data-sidebar-toggle="true">
        @template.tag.icon(name = "panel-left")
    </button>
    <div class="h-4 w-px bg-border shrink-0" aria-hidden="true"></div>
    <nav aria-label="Breadcrumb" class="breadcrumb min-w-0 flex-1 overflow-hidden">
        <ol class="flex-nowrap overflow-hidden">
            <li class="min-w-0">
                <span class="truncate">
                    ${layout.activeRealm().displayName() != null ? layout.activeRealm().displayName() : layout.activeRealm().name()}
                </span>
            </li>
            @if(layout.breadcrumbs() != null && !layout.breadcrumbs().isEmpty())
                @for(int i = 0; i < layout.breadcrumbs().size(); i++)
                    !{AdminBreadcrumbItem crumb = layout.breadcrumbs().get(i);}
                    !{boolean isLast = (i == layout.breadcrumbs().size() - 1);}
                    <li aria-hidden="true" class="shrink-0 text-muted-foreground/60">/</li>
                    <li class="min-w-0">
                        @if(isLast)
                            <span class="font-medium truncate" aria-current="page">
                                ${localizer.localize(crumb.labelKey())}
                            </span>
                        @elseif(crumb.href() != null && !crumb.href().isBlank())
                            <a href="${crumb.href()}" class="truncate">
                                ${localizer.localize(crumb.labelKey())}
                            </a>
                        @else
                            <span class="truncate">
                                ${localizer.localize(crumb.labelKey())}
                            </span>
                        @endif
                    </li>
                @endfor
            @else
                <li aria-hidden="true" class="shrink-0 text-muted-foreground/60">/</li>
                <li class="min-w-0">
                    <span class="font-medium truncate" aria-current="page">
                        ${localizer.localize(layout.activeNavLabelKey())}
                    </span>
                </li>
            @endif
        </ol>
    </nav>
    <div class="ml-auto flex items-center gap-1 shrink-0 relative z-10">
        @template.tag.localeSwitcher(localizer = localizer)
        <button type="button"
                class="btn shrink-0"
                data-variant="ghost"
                data-size="icon-sm"
                data-theme-toggle="true"
                aria-label="${localizer.text("admin.header.toggleTheme")}"
                title="${localizer.text("admin.header.toggleTheme")}">
            @template.tag.icon(name = "sun", className = "size-4 shrink-0 hidden dark:block")
            @template.tag.icon(name = "moon", className = "size-4 shrink-0 block dark:hidden")
            <span class="sr-only">${localizer.localize("admin.header.toggleTheme")}</span>
        </button>
    </div>
</header>
