@import gg.jte.Content

@param String variant = "neutral"
@param Content label = null
@param String text = null
@param String id = null
@param String statusPillKey = null
@param String enabledLabel = null
@param String disabledLabel = null
@param String extraClass = ""
@param String title = null

!{
    String resolvedVariant = switch (variant == null ? "neutral" : variant.trim().toLowerCase()) {
        case "success", "danger", "info", "warning" -> variant.trim().toLowerCase();
        default -> "neutral";
    };
    String cssClasses = (extraClass != null && !extraClass.isBlank()) ? "badge " + extraClass.trim() : "badge";
}

<span class="${cssClasses}"
      data-variant="status"
      data-status="${resolvedVariant}"
      id="${id}"
      title="${title}"
      data-status-pill="${statusPillKey}"
      data-enabled-label="${enabledLabel}"
      data-disabled-label="${disabledLabel}">@if(statusPillKey != null)<span data-status-label>@if(label != null)${label}@elseif(text != null)${text}@endif</span>@elseif(label != null)${label}@elseif(text != null)${text}@endif</span>
