@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.user.domain.User
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param User user
@param String publicMetadataJson = "{}"
@param String privateMetadataJson = "{}"
@param String metadataErrorMessage = null
@param String metadataStatusMessage = null

!{String baseUrl = "/admin/realms/" + realm.name() + "/users/" + user.id().toString();}

<div id="user-metadata-section" class="space-y-6">
    @if(metadataErrorMessage != null)
        <div role="alert" class="alert" data-variant="destructive">
            @template.tag.icon(name = "alert-circle")
            <h2>${localizer.localize("common.alert.errorTitle")}</h2>
            <section>${metadataErrorMessage}</section>
        </div>
    @endif

    @if(metadataStatusMessage != null)
        <div role="status" class="alert">
            @template.tag.icon(name = "check-circle")
            <h2>${metadataStatusMessage}</h2>
        </div>
    @endif

    <form id="user-metadata-form"
          method="post"
          action="${baseUrl}/metadata"
          hx-post="${baseUrl}/metadata"
          hx-target="#user-metadata-section"
          hx-swap="outerHTML"
          hx-disabled-elt="#user-metadata-submit"
          class="space-y-6">
        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

        <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
            <div class="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.metadata.public.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.metadata.public.description")}</p>
                </div>
                <span class="badge shrink-0 self-start" data-variant="secondary">
                    @template.tag.icon(name = "globe", className = "size-3 shrink-0")
                    <span>${localizer.localize("admin.users.metadata.public.badge")}</span>
                </span>
            </div>
            <div class="space-y-2">
                <label for="user-public-metadata" class="label">${localizer.localize("admin.users.metadata.jsonLabel")}</label>
                <textarea id="user-public-metadata"
                          name="publicMetadata"
                          rows="8"
                          spellcheck="false"
                          aria-describedby="user-public-metadata-help"
                          class="textarea w-full font-mono text-xs">${publicMetadataJson}</textarea>
                <p id="user-public-metadata-help" class="text-xs text-muted-foreground">${localizer.localize("admin.users.metadata.limitsHelp")}</p>
            </div>
        </section>

        <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
            <div class="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.users.metadata.private.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.metadata.private.description")}</p>
                </div>
                <span class="badge shrink-0 self-start" data-variant="outline">
                    @template.tag.icon(name = "lock", className = "size-3 shrink-0")
                    <span>${localizer.localize("admin.users.metadata.private.badge")}</span>
                </span>
            </div>
            <div class="space-y-2">
                <label for="user-private-metadata" class="label">${localizer.localize("admin.users.metadata.jsonLabel")}</label>
                @if(layout.readOnly())
                    <p class="text-sm text-muted-foreground rounded-md border border-border bg-muted/40 px-3 py-2.5">
                        ${localizer.localize("admin.users.metadata.private.redacted")}
                    </p>
                @else
                    <textarea id="user-private-metadata"
                              name="privateMetadata"
                              rows="8"
                              spellcheck="false"
                              aria-describedby="user-private-metadata-help"
                              class="textarea w-full font-mono text-xs">${privateMetadataJson}</textarea>
                    <p id="user-private-metadata-help" class="text-xs text-muted-foreground">${localizer.localize("admin.users.metadata.private.auditHelp")}</p>
                @endif
            </div>
        </section>

        @if(layout.canEditActiveRealm())
            <div class="flex items-center justify-end">
                <button id="user-metadata-submit" type="submit" class="btn" data-variant="primary">${localizer.localize("common.save")}</button>
            </div>
        @endif
    </form>
</div>
