@import java.util.List
@import com.yigitucun.warden.realm.domain.RealmSearchSummary
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param List<RealmSearchSummary> realms = List.of()
@param String activeRealmName = ""
@param String searchQuery = ""
@param boolean hasMoreRealms = false

@if(realms.isEmpty())
    <p class="px-2.5 py-2 text-xs text-muted-foreground">
        ${localizer.localize("admin.realmSelector.emptySearch")}
    </p>
@else
    <div role="listbox" id="active-realm-select-listbox" class="max-h-60 overflow-y-auto py-1 space-y-0.5">
        @for(RealmSearchSummary realm : realms)
            !{boolean isActive = realm.name().equals(activeRealmName);}
            <a href="/admin?realm=${realm.name()}"
               role="option"
               data-value="${realm.name()}"
               aria-selected="${isActive ? "true" : "false"}"
               class="flex items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-sm transition-colors ${isActive ? "bg-accent text-accent-foreground font-medium" : "text-foreground hover:bg-accent/60"}">
                <span class="truncate">
                    ${realm.displayName() != null ? realm.displayName() : realm.name()} (${realm.name()})
                </span>
                @if(isActive)
                    @template.tag.icon(name = "check", className = "size-3.5 shrink-0 text-foreground")
                @endif
            </a>
        @endfor
    </div>
    @if(hasMoreRealms)
        <p class="border-t px-2.5 py-1.5 text-[11px] text-muted-foreground">
            ${localizer.localize("admin.realmSelector.moreHint")}
        </p>
    @endif
@endif
