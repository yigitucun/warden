@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer

<dialog id="warden-confirm-dialog"
        class="alert-dialog"
        role="alertdialog"
        aria-labelledby="warden-confirm-dialog-title"
        aria-describedby="warden-confirm-dialog-description">
    <div>
        <header>
            <figure>@template.tag.icon(name = "trash", className = "size-5 shrink-0 text-destructive")</figure>
            <h2 id="warden-confirm-dialog-title">${localizer.localize("common.confirm.title")}</h2>
            <p id="warden-confirm-dialog-description"></p>
        </header>
        <footer>
            <button type="button" class="btn" data-variant="outline" data-confirm-cancel>
                ${localizer.localize("common.cancel")}
            </button>
            <button type="button" class="btn" data-variant="destructive" data-confirm-ok>
                ${localizer.localize("common.confirm.action")}
            </button>
        </footer>
    </div>
</dialog>
