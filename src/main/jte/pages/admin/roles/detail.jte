@import java.util.List
@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.permission.domain.Permission
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.role.domain.Role
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param Role role
@param boolean isProtected = false
@param List<Permission> assignedPermissions = List.of()
@param String statusMessage = null
@param String errorMessage = null

!{String roleBaseUrl = "/admin/realms/" + realm.name() + "/roles/" + role.id().toString();}

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = role.name(),
    content = @`
        <div class="space-y-6">
            <div class="space-y-3">
                <a href="/admin/realms/${realm.name()}/roles"
                   class="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground transition-colors">
                    @template.tag.icon(name = "arrow-left", className = "size-4 shrink-0")
                    <span>${localizer.localize("admin.roles.detail.back")}</span>
                </a>

                <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div class="space-y-1 min-w-0">
                        <div class="flex flex-wrap items-center gap-2">
                            <h1 class="text-2xl font-semibold tracking-tight font-mono">${role.name()}</h1>
                            @if(isProtected)
                                <span class="badge" data-variant="secondary">
                                    @template.tag.icon(name = "lock", dataIcon = "inline-start")
                                    <span>${localizer.localize("admin.roles.badge.system")}</span>
                                </span>
                            @endif
                        </div>
                        <p class="text-sm text-muted-foreground">
                            ${role.description() != null && !role.description().isBlank() ? role.description() : localizer.text("admin.roles.detail.descriptionPlaceholder")}
                        </p>
                    </div>
                </div>
            </div>

            @if(errorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            @template.pages.admin.roles.permissionsSection(
                localizer = localizer,
                layout = layout,
                realm = realm,
                role = role,
                assignedPermissions = assignedPermissions
            )

            <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.roles.detail.settings.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.roles.detail.settings.description")}</p>
                </div>

                <form method="post" action="${roleBaseUrl}" class="space-y-4 max-w-xl">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">
                    <div class="field gap-2">
                        <label for="role-detail-description" class="label">${localizer.localize("admin.roles.field.description")}</label>
                        <textarea id="role-detail-description"
                                  name="description"
                                  rows="2"
                                  maxlength="255"
                                  placeholder="${localizer.text("admin.roles.field.descriptionPlaceholder")}"
                                  class="textarea w-full">${role.description() != null ? role.description() : ""}</textarea>
                    </div>
                    <div class="flex items-center justify-end">
                        <button type="submit" class="btn" data-variant="outline">${localizer.localize("common.save")}</button>
                    </div>
                </form>
            </section>
        </div>
    `
)
