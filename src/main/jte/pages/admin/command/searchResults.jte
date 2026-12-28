@import java.util.List
@import com.yigitucun.warden.client.domain.OAuth2Client
@import com.yigitucun.warden.organization.application.OrganizationSummary
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param String realmName
@param String query = ""
@param List<User> users = List.of()
@param List<OAuth2Client> clients = List.of()
@param List<OrganizationSummary> organizations = List.of()

@if(!users.isEmpty())
    <div role="separator" aria-hidden="true" class="my-1 h-px bg-border"></div>
    <div role="group" aria-labelledby="cmd-group-users">
        <div role="heading" id="cmd-group-users" class="px-2 py-1.5 text-xs font-medium text-muted-foreground">
            ${localizer.localize("admin.header.command.group.users")}
        </div>
        @for(User user : users)
            <a href="/admin/realms/${realmName}/users/${user.id().toString()}"
               role="option"
               data-force="true"
               class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                @template.tag.icon(name = "user", className = "size-4 shrink-0 text-muted-foreground")
                <span class="min-w-0 flex-1 truncate font-medium">${user.username()}</span>
                @if(user.email() != null && !user.email().isBlank())
                    <span class="max-w-[12rem] truncate font-mono text-xs text-muted-foreground">${user.email()}</span>
                @endif
            </a>
        @endfor
    </div>
@endif

@if(!clients.isEmpty())
    <div role="separator" aria-hidden="true" class="my-1 h-px bg-border"></div>
    <div role="group" aria-labelledby="cmd-group-clients">
        <div role="heading" id="cmd-group-clients" class="px-2 py-1.5 text-xs font-medium text-muted-foreground">
            ${localizer.localize("admin.header.command.group.clients")}
        </div>
        @for(OAuth2Client client : clients)
            <a href="/admin/realms/${realmName}/clients/${client.id().toString()}"
               role="option"
               data-force="true"
               class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                @template.tag.icon(name = "clients", className = "size-4 shrink-0 text-muted-foreground")
                <span class="min-w-0 flex-1 truncate font-medium">${client.clientName() != null && !client.clientName().isBlank() ? client.clientName() : client.clientId()}</span>
                <span class="max-w-[10rem] truncate font-mono text-xs text-muted-foreground">${client.clientId()}</span>
            </a>
        @endfor
    </div>
@endif

@if(!organizations.isEmpty())
    <div role="separator" aria-hidden="true" class="my-1 h-px bg-border"></div>
    <div role="group" aria-labelledby="cmd-group-orgs">
        <div role="heading" id="cmd-group-orgs" class="px-2 py-1.5 text-xs font-medium text-muted-foreground">
            ${localizer.localize("admin.header.command.group.organizations")}
        </div>
        @for(OrganizationSummary org : organizations)
            <a href="/admin/realms/${realmName}/organizations/${org.id().toString()}"
               role="option"
               data-force="true"
               class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground">
                @template.tag.icon(name = "building-2", className = "size-4 shrink-0 text-muted-foreground")
                <span class="min-w-0 flex-1 truncate font-medium">${org.displayName()}</span>
                <span class="max-w-[10rem] truncate font-mono text-xs text-muted-foreground">${org.name()}</span>
            </a>
        @endfor
    </div>
@endif
