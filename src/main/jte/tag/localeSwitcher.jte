@import com.yigitucun.warden.web.WardenLocalizer

@param WardenLocalizer localizer

!{
    String currentLang = localizer != null ? localizer.languageCode() : "en";
    String targetLang = "tr".equals(currentLang) ? "en" : "tr";
    String label = "tr".equals(currentLang) ? "EN" : "TR";
    String ariaKey = "tr".equals(currentLang) ? "ui.locale.switchToEn" : "ui.locale.switchToTr";
}

<a href="?lang=${targetLang}"
   hx-boost="false"
   data-locale-switch="${targetLang}"
   class="btn shrink-0 whitespace-nowrap text-xs font-medium"
   data-variant="ghost"
   data-size="sm"
   aria-label="${localizer.text(ariaKey)}"
   title="${localizer.text(ariaKey)}">
    @template.tag.icon(name = "globe", className = "size-3.5 shrink-0", dataIcon = "inline-start")
    <span>${label}</span>
</a>
