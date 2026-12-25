@import com.yigitucun.warden.admin.web.AdminBreadcrumbItem
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout

<header class="h-14 border-b px-6 flex items-center gap-3 bg-background">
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
    <nav aria-label="Breadcrumb" class="flex items-center gap-2 text-sm min-w-0">
        <span class="text-muted-foreground truncate">
            ${layout.activeRealm().displayName() != null ? layout.activeRealm().displayName() : layout.activeRealm().name()}
        </span>
        @if(layout.breadcrumbs() != null && !layout.breadcrumbs().isEmpty())
            @for(int i = 0; i < layout.breadcrumbs().size(); i++)
                !{AdminBreadcrumbItem crumb = layout.breadcrumbs().get(i);}
                !{boolean isLast = (i == layout.breadcrumbs().size() - 1);}
                <span class="text-muted-foreground/60 shrink-0" aria-hidden="true">/</span>
                @if(isLast)
                    <span class="font-medium text-foreground truncate" aria-current="page">
                        ${localizer.localize(crumb.labelKey())}
                    </span>
                @elseif(crumb.href() != null && !crumb.href().isBlank())
                    <a href="${crumb.href()}"
                       class="text-muted-foreground hover:text-foreground transition-colors truncate focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm">
                        ${localizer.localize(crumb.labelKey())}
                    </a>
                @else
                    <span class="text-muted-foreground truncate">
                        ${localizer.localize(crumb.labelKey())}
                    </span>
                @endif
            @endfor
        @else
            <span class="text-muted-foreground/60 shrink-0" aria-hidden="true">/</span>
            <span class="font-medium text-foreground truncate" aria-current="page">
                ${localizer.localize(layout.activeNavLabelKey())}
            </span>
        @endif
    </nav>
    <button type="button"
            class="btn ml-auto shrink-0"
            data-variant="ghost"
            data-size="icon-sm"
            data-theme-toggle="true"
            aria-label="${localizer.text("admin.header.toggleTheme")}"
            title="${localizer.text("admin.header.toggleTheme")}">
        @template.tag.icon(name = "sun", className = "size-4 shrink-0 hidden dark:block")
        @template.tag.icon(name = "moon", className = "size-4 shrink-0 block dark:hidden")
        <span class="sr-only">${localizer.localize("admin.header.toggleTheme")}</span>
    </button>
</header>
