@param String id
@param String path
@param String label
@param String value
@param boolean readOnly = false

!{
    String resolvedValue = (value != null && !value.isBlank()) ? value : "#000000";
}

<div class="space-y-1.5" data-studio-color-group="${path}">
    <label for="${id}" class="label text-xs text-muted-foreground">${label}</label>
    <div class="flex items-center gap-2">
        <span class="color-swatch-wrap">
            <input type="color"
                   data-studio-color-picker="${path}"
                   value="${resolvedValue}"
                   aria-label="${label}"
                   class="color-swatch-input"
                   disabled="${readOnly}">
        </span>
        <input id="${id}"
               type="text"
               maxlength="7"
               data-studio-color-hex="${path}"
               value="${resolvedValue}"
               class="input w-full font-mono text-xs uppercase"
               placeholder="#000000"
               autocomplete="off"
               spellcheck="false"
               readonly="${readOnly}">
    </div>
</div>
