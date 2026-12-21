@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String importErrorMessage = null
@param String importStatusMessage = null
@param String selectedImportStrategy = "SKIP_EXISTING"

<section id="realm-export-import" class="rounded-xl border bg-card p-5 sm:p-6 space-y-5">
    <div class="space-y-1">
        <h2 class="text-base font-semibold tracking-tight text-foreground">${localizer.localize("admin.realms.portability.title")}</h2>
        <p class="text-sm text-muted-foreground">${localizer.localize("admin.realms.portability.description")}</p>
    </div>

    <div class="space-y-2">
        <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.realms.export.label")}</p>
        <div class="flex flex-wrap items-center gap-2">
            <a href="/admin/realms/${realm.name()}/export?format=json"
               class="btn"
               data-variant="outline">
                @template.tag.icon(name = "download", dataIcon = "inline-start")
                <span>${localizer.localize("admin.realms.export.json")}</span>
            </a>
            <a href="/admin/realms/${realm.name()}/export?format=yaml"
               class="btn"
               data-variant="outline">
                @template.tag.icon(name = "download", dataIcon = "inline-start")
                <span>${localizer.localize("admin.realms.export.yaml")}</span>
            </a>
        </div>
        <p class="text-xs text-muted-foreground">${localizer.localize("admin.realms.export.hint")}</p>
    </div>

    <hr class="border-border">

    <form id="import-realm-form"
          method="post"
          action="/admin/realms/${realm.name()}/import"
          enctype="multipart/form-data"
          class="space-y-4">
        <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

        <div class="space-y-1">
            <h3 class="text-sm font-medium text-foreground">${localizer.localize("admin.realms.import.title")}</h3>
            <p class="text-xs text-muted-foreground">${localizer.localize("admin.realms.import.description")}</p>
        </div>

        @if(importErrorMessage != null)
            <div role="alert" class="alert" data-variant="destructive">
                @template.tag.icon(name = "alert-circle")
                <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                <section>${importErrorMessage}</section>
            </div>
        @endif

        @if(importStatusMessage != null)
            <div role="status" class="alert">
                @template.tag.icon(name = "check-circle")
                <h2>${localizer.localize("common.alert.statusTitle")}</h2>
                <section>${importStatusMessage}</section>
            </div>
        @endif

        <div class="grid gap-4 sm:grid-cols-2">
            <div class="space-y-2">
                <label for="realm-import-file" class="label">${localizer.localize("admin.realms.import.field.file")}</label>
                <input id="realm-import-file"
                       name="file"
                       type="file"
                       accept=".json,.yaml,.yml,application/json,application/yaml,text/yaml"
                       class="input w-full"
                       required>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.realms.import.field.fileHelp")}</p>
            </div>

            <div class="space-y-2">
                <label for="realm-import-strategy" class="label">${localizer.localize("admin.realms.import.field.strategy")}</label>
                <select id="realm-import-strategy" name="strategy" class="select w-full">
                    <option value="SKIP_EXISTING" selected="${"SKIP_EXISTING".equals(selectedImportStrategy)}">${localizer.localize("admin.realms.import.strategy.skipExisting")}</option>
                    <option value="UPSERT" selected="${"UPSERT".equals(selectedImportStrategy)}">${localizer.localize("admin.realms.import.strategy.upsert")}</option>
                </select>
                <p class="text-xs text-muted-foreground">${localizer.localize("admin.realms.import.field.strategyHelp")}</p>
            </div>
        </div>

        <div class="flex items-center justify-end pt-2">
            <button type="submit" class="btn" data-variant="outline">
                @template.tag.icon(name = "upload", dataIcon = "inline-start")
                <span>${localizer.localize("admin.realms.import.action.submit")}</span>
            </button>
        </div>
    </form>
</section>
