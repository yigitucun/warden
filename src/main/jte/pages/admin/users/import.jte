@import com.yigitucun.warden.admin.web.AdminLayoutModel
@import com.yigitucun.warden.realm.domain.Realm
@import com.yigitucun.warden.userimport.application.BulkImportConflictMode
@import com.yigitucun.warden.userimport.application.BulkUserImportError
@import com.yigitucun.warden.userimport.application.BulkUserImportResult
@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer
@param AdminLayoutModel layout
@param Realm realm
@param String selectedFormat = "JSON"
@param String selectedConflictMode = "SKIP"
@param BulkUserImportResult importResult = null
@param String errorMessage = null

@template.layout.admin(
    localizer = localizer,
    layout = layout,
    pageTitle = localizer.text("admin.users.import.title"),
    content = @`
        <div class="space-y-6">
            <div class="space-y-2">
                <a href="/admin/realms/${realm.name()}/users" class="btn -ms-2.5" data-variant="ghost">
                    @template.tag.icon(name = "arrow-left", dataIcon = "inline-start")
                    <span>${localizer.localize("admin.users.action.backToList")}</span>
                </a>
                <div class="space-y-1">
                    <h1 class="text-2xl font-semibold tracking-tight">${localizer.localize("admin.users.import.title")}</h1>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.import.description", realm.name())}</p>
                </div>
            </div>

            @if(errorMessage != null)
                <div role="alert" class="alert" data-variant="destructive">
                    @template.tag.icon(name = "alert-circle")
                    <h2>${localizer.localize("common.alert.errorTitle")}</h2>
                    <section>${errorMessage}</section>
                </div>
            @endif

            @if(importResult != null)
                !{
                    boolean abortedFail = !importResult.dryRun()
                            && importResult.conflictMode() == BulkImportConflictMode.FAIL
                            && importResult.failed() > 0;
                    String alertVariant = abortedFail ? "destructive" : "default";
                    String alertIcon = abortedFail ? "alert-circle" : (importResult.dryRun() ? "info" : "check-circle");
                }
                <section id="bulk-import-results" class="space-y-4">
                    <div role="${abortedFail ? "alert" : "status"}" class="alert" data-variant="${alertVariant}">
                        @template.tag.icon(name = alertIcon)
                        <h2>
                            @if(importResult.dryRun())
                                ${localizer.localize("admin.users.import.result.dryRunTitle")}
                            @elseif(abortedFail)
                                ${localizer.localize("admin.users.import.result.abortedTitle")}
                            @else
                                ${localizer.localize("admin.users.import.result.completedTitle")}
                            @endif
                        </h2>
                        <section>
                            @if(importResult.dryRun())
                                ${localizer.localize("admin.users.import.result.dryRunDescription")}
                            @elseif(abortedFail)
                                ${localizer.localize("admin.users.import.result.abortedDescription")}
                            @else
                                ${localizer.localize("admin.users.import.result.completedDescription")}
                            @endif
                        </section>
                    </div>

                    <div class="grid gap-3 grid-cols-2 sm:grid-cols-5">
                        <div class="rounded-lg border bg-card p-4 space-y-1">
                            <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.users.import.summary.total")}</p>
                            <p class="text-2xl font-semibold tracking-tight tabular-nums">${importResult.total()}</p>
                        </div>
                        <div class="rounded-lg border bg-card p-4 space-y-1">
                            <p class="text-xs font-medium text-muted-foreground">
                                ${importResult.dryRun() ? localizer.localize("admin.users.import.summary.wouldCreate") : localizer.localize("admin.users.import.summary.created")}
                            </p>
                            <p class="text-2xl font-semibold tracking-tight tabular-nums">${importResult.created()}</p>
                        </div>
                        <div class="rounded-lg border bg-card p-4 space-y-1">
                            <p class="text-xs font-medium text-muted-foreground">
                                ${importResult.dryRun() ? localizer.localize("admin.users.import.summary.wouldUpdate") : localizer.localize("admin.users.import.summary.updated")}
                            </p>
                            <p class="text-2xl font-semibold tracking-tight tabular-nums">${importResult.updated()}</p>
                        </div>
                        <div class="rounded-lg border bg-card p-4 space-y-1">
                            <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.users.import.summary.skipped")}</p>
                            <p class="text-2xl font-semibold tracking-tight tabular-nums">${importResult.skipped()}</p>
                        </div>
                        <div class="rounded-lg border bg-card p-4 space-y-1">
                            <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.users.import.summary.failed")}</p>
                            <p class="text-2xl font-semibold tracking-tight tabular-nums">${importResult.failed()}</p>
                        </div>
                    </div>

                    @if(!importResult.errors().isEmpty())
                        <div class="warden-table-card">
                            <div class="table-container" tabindex="0">
                                <table class="table">
                                    <thead>
                                        <tr>
                                            <th scope="col" class="text-right w-20">${localizer.localize("admin.users.import.errors.row")}</th>
                                            <th scope="col" class="text-left">${localizer.localize("admin.users.import.errors.identifier")}</th>
                                            <th scope="col" class="text-left">${localizer.localize("admin.users.import.errors.field")}</th>
                                            <th scope="col" class="text-left">${localizer.localize("admin.users.import.errors.message")}</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        @for(BulkUserImportError err : importResult.errors())
                                            <tr>
                                                <td class="text-right tabular-nums align-middle">${err.rowNumber()}</td>
                                                <td class="font-mono text-xs align-middle">${err.identifier() != null ? err.identifier() : "-"}</td>
                                                <td class="font-mono text-xs align-middle">${err.field()}</td>
                                                <td class="text-sm align-middle">${err.message()}</td>
                                            </tr>
                                        @endfor
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    @endif
                </section>
            @endif

            <div class="rounded-xl border bg-card p-5 sm:p-6">
                <form id="bulk-user-import-form"
                      method="post"
                      action="/admin/realms/${realm.name()}/users/import"
                      hx-boost="false"
                      enctype="multipart/form-data"
                      class="space-y-5">
                    <input type="hidden" name="${layout.csrfParameterName()}" value="${layout.csrfToken()}">

                    <div class="grid gap-4 sm:grid-cols-2">
                        <div class="space-y-2">
                            <label for="bulk-import-format" class="label">${localizer.localize("admin.users.import.field.format")}</label>
                            <select id="bulk-import-format" name="format" class="select w-full">
                                <option value="JSON" selected="${"JSON".equals(selectedFormat)}">JSON</option>
                                <option value="CSV" selected="${"CSV".equals(selectedFormat)}">CSV</option>
                            </select>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.users.import.field.formatHelp")}</p>
                        </div>

                        <div class="space-y-2">
                            <label for="bulk-import-conflict-mode" class="label">${localizer.localize("admin.users.import.field.conflictMode")}</label>
                            <select id="bulk-import-conflict-mode" name="conflictMode" class="select w-full">
                                <option value="SKIP" selected="${"SKIP".equals(selectedConflictMode)}">${localizer.localize("admin.users.import.conflictMode.skip")}</option>
                                <option value="FAIL" selected="${"FAIL".equals(selectedConflictMode)}">${localizer.localize("admin.users.import.conflictMode.fail")}</option>
                                <option value="UPSERT" selected="${"UPSERT".equals(selectedConflictMode)}">${localizer.localize("admin.users.import.conflictMode.upsert")}</option>
                            </select>
                            <p class="text-xs text-muted-foreground">${localizer.localize("admin.users.import.field.conflictModeHelp")}</p>
                        </div>
                    </div>

                    <div class="space-y-2">
                        <label for="bulk-import-file" class="label">${localizer.localize("admin.users.import.field.file")}</label>
                        <input id="bulk-import-file"
                               name="file"
                               type="file"
                               accept=".json,.csv,application/json,text/csv"
                               class="input w-full">
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.users.import.field.fileHelp")}</p>
                    </div>

                    <div class="space-y-2">
                        <label for="bulk-import-payload" class="label">${localizer.localize("admin.users.import.field.payload")}</label>
                        <textarea id="bulk-import-payload"
                                  name="payload"
                                  rows="10"
                                  spellcheck="false"
                                  class="textarea w-full font-mono text-xs"
                                  placeholder="${localizer.text("admin.users.import.field.payloadPlaceholder")}"></textarea>
                        <p class="text-xs text-muted-foreground">${localizer.localize("admin.users.import.field.payloadHelp")}</p>
                    </div>

                    <div class="flex flex-wrap items-center justify-end gap-2 pt-2">
                        <a href="/admin/realms/${realm.name()}/users" class="btn" data-variant="ghost">${localizer.localize("common.cancel")}</a>
                        <button id="bulk-import-dry-run-btn"
                                type="submit"
                                name="dryRun"
                                value="true"
                                class="btn"
                                data-variant="outline">
                            @template.tag.icon(name = "shield-check", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.users.import.action.dryRun")}</span>
                        </button>
                        <button id="bulk-import-submit-btn"
                                type="submit"
                                name="dryRun"
                                value="false"
                                class="btn"
                                data-variant="primary">
                            @template.tag.icon(name = "upload", dataIcon = "inline-start")
                            <span>${localizer.localize("admin.users.import.action.import")}</span>
                        </button>
                    </div>
                </form>
            </div>

            <div class="rounded-xl border bg-card p-5 sm:p-6 space-y-4">
                <div class="space-y-1">
                    <h2 class="text-base font-semibold tracking-tight">${localizer.localize("admin.users.import.examples.title")}</h2>
                    <p class="text-sm text-muted-foreground">${localizer.localize("admin.users.import.examples.description")}</p>
                </div>

                <div class="grid gap-4 lg:grid-cols-2">
                    <div class="space-y-2">
                        <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.users.import.examples.jsonLabel")}</p>
                        <pre class="rounded-lg border bg-muted p-3 font-mono text-xs overflow-x-auto">{
  "users": [
    {
      "username": "alice",
      "email": "alice@example.com",
      "emailVerified": true,
      "firstName": "Alice",
      "lastName": "Example",
      "enabled": true,
      "passwordHash": "$2b$10$...",
      "roles": ["user"],
      "groups": ["engineering"],
      "publicMetadata": { "plan": "pro" }
    }
  ]
}</pre>
                    </div>

                    <div class="space-y-2">
                        <p class="text-xs font-medium text-muted-foreground">${localizer.localize("admin.users.import.examples.csvLabel")}</p>
                        <pre class="rounded-lg border bg-muted p-3 font-mono text-xs overflow-x-auto">username,email,emailVerified,firstName,lastName,enabled,passwordHash,roles,groups,publicMetadata
alice,alice@example.com,true,Alice,Example,true,$2b$10$...,user;editor,engineering,"{""plan"":""pro""}"</pre>
                    </div>
                </div>

                <p class="text-xs text-muted-foreground">${localizer.localize("admin.users.import.examples.hashNote")}</p>
            </div>
        </div>
    `
)
